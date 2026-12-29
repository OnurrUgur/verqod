import Foundation
import Darwin

// Prototype filesystem implementation. A file-only checkpoint is not a
// tamper-resistant trust anchor against another process running as the owner.
// Runtime never provisions or resets missing state; production needs a
// separate protected anchor and an explicit signed provisioning mechanism.
struct CheckpointRecord: Codable {
    let schema: Int
    let sequence: UInt64
    let payloadSHA256: String
    let product: String
    let channel: String
    let keyID: String
    let observedAt: Int64

    init(_ checkpoint: ManifestCheckpoint, now: Int64) throws {
        guard (1...4_102_444_800).contains(now) else { throw UpdateError.invalidValidity }
        schema = 1; sequence = checkpoint.sequence; payloadSHA256 = checkpoint.payloadSHA256
        product = checkpoint.product; channel = checkpoint.channel; keyID = checkpoint.keyID
        observedAt = now
    }
    func checkpoint() throws -> ManifestCheckpoint {
        guard schema == 1, (1...4_102_444_800).contains(observedAt) else { throw UpdateError.checkpointUnavailable }
        return try ManifestCheckpoint(sequence: sequence, payloadSHA256: payloadSHA256, product: product, channel: channel, keyID: keyID)
    }
    func bytes() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
    func effectiveTime(_ now: Int64) throws -> Int64 {
        guard (1...4_102_444_800).contains(now), now >= observedAt - 300 else { throw UpdateError.invalidValidity }
        return max(now, observedAt)
    }
}

struct PersistentCheckpointStore {
    let directory: URL
    private static let file = "checkpoint.json"
    private static let lock = "checkpoint.lock"

    private func validate(_ fd: Int32, type: mode_t, permissions: mode_t) throws {
        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == type, info.st_uid == geteuid(),
              (info.st_mode & 0o7777) == permissions,
              type != S_IFREG || info.st_nlink == 1 else { throw UpdateError.checkpointUnavailable }
    }
    /// Do not report an operation successful if the named directory or lock
    /// inode was exchanged. This detects common file substitution, but is
    /// not a non-replaceable lease or safe irreversible-install commit gate.
    private func verifyNamedLease(dir: Int32, lock: Int32) throws {
        try validate(dir, type: S_IFDIR, permissions: 0o700)
        try validate(lock, type: S_IFREG, permissions: 0o600)
        var openedDir = stat(), namedDir = stat(), openedLock = stat(), namedLock = stat()
        guard fstat(dir, &openedDir) == 0, lstat(directory.path, &namedDir) == 0,
              namedDir.st_mode & S_IFMT == S_IFDIR, openedDir.st_dev == namedDir.st_dev,
              openedDir.st_ino == namedDir.st_ino,
              fstat(lock, &openedLock) == 0, fstatat(dir, Self.lock, &namedLock, AT_SYMLINK_NOFOLLOW) == 0,
              namedLock.st_mode & S_IFMT == S_IFREG, openedLock.st_dev == namedLock.st_dev,
              openedLock.st_ino == namedLock.st_ino else { throw UpdateError.checkpointUnavailable }
    }
    /// Repair creation is deliberately explicit and must only be invoked
    /// after the caller validates an existing protected anchor and signed
    /// evidence. Normal verification never recreates missing state.
    func withLock<T>(provision: Bool = false, repair: Bool = false, _ body: (Int32) throws -> T) throws -> T {
        guard directory.isFileURL, !(provision && repair) else { throw UpdateError.checkpointUnavailable }
        if repair {
            if mkdir(directory.path, 0o700) == 0 {
                let parent = open(directory.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard parent >= 0 else { throw UpdateError.checkpointUnavailable }
                defer { close(parent) }
                guard fsync(parent) == 0, fcntl(parent, F_FULLFSYNC) == 0 else { throw UpdateError.checkpointUnavailable }
            } else if errno != EEXIST { throw UpdateError.checkpointUnavailable }
        }
        let dir = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dir >= 0 else { throw UpdateError.checkpointUnavailable }
        defer { close(dir) }
        try validate(dir, type: S_IFDIR, permissions: 0o700)
        let flags = O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        var created = false
        var lock: Int32
        if provision || repair {
            lock = openat(dir, Self.lock, flags | O_CREAT | O_EXCL | O_EXLOCK, 0o600)
            if lock >= 0 { created = true }
            else if repair && errno == EEXIST { lock = openat(dir, Self.lock, flags) }
        } else { lock = openat(dir, Self.lock, flags) }
        guard lock >= 0 else { throw UpdateError.checkpointUnavailable }
        defer { close(lock) }
        try validate(lock, type: S_IFREG, permissions: 0o600)
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else { throw UpdateError.checkpointUnavailable }
        defer { flock(lock, LOCK_UN) }
        try verifyNamedLease(dir: dir, lock: lock)
        // If interrupted after provisioning the marker, normal startup must
        // fail closed and provisioning cannot be silently attempted again.
        if created {
            guard fcntl(lock, F_FULLFSYNC) == 0, fsync(dir) == 0, fcntl(dir, F_FULLFSYNC) == 0 else { throw UpdateError.checkpointUnavailable }
        }
        let result = try body(dir)
        try verifyNamedLease(dir: dir, lock: lock)
        return result
    }
    func readBytes(_ dir: Int32, maximum: Int = 4096) throws -> Data {
        guard let data = try readBytesIfPresent(dir, maximum: maximum) else { throw UpdateError.checkpointUnavailable }
        return data
    }
    /// Return nil ONLY for literal absence; unsafe symlinks, permissions, IO
    /// errors, wrong file types and oversized states are never repairable as absence.
    func readBytesIfPresent(_ dir: Int32, maximum: Int = 4096) throws -> Data? {
        let fd = openat(dir, Self.file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw UpdateError.checkpointUnavailable }
        defer { close(fd) }
        try validate(fd, type: S_IFREG, permissions: 0o600)
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw UpdateError.checkpointUnavailable }
            if count == 0 { break }
            guard data.count + count <= maximum else { throw UpdateError.checkpointUnavailable }
            data.append(contentsOf: buffer.prefix(count))
        }
        return data
    }
    func readRecord(_ dir: Int32) throws -> CheckpointRecord {
        let data = try readBytes(dir)
        guard let record = try? JSONDecoder().decode(CheckpointRecord.self, from: data),
              (try? record.bytes()) == data, (try? record.checkpoint()) != nil else { throw UpdateError.checkpointUnavailable }
        return record
    }
    func writeRecord(_ current: CheckpointRecord, dir: Int32, provision: Bool = false) throws {
        try writeBytes(current.bytes(), dir: dir, provision: provision)
    }
    func writeBytes(_ bytes: Data, dir: Int32, provision: Bool = false, maximum: Int = 4096) throws {
        guard !bytes.isEmpty, bytes.count <= maximum else { throw UpdateError.checkpointUnavailable }
        let name = "pending-" + UUID().uuidString
        let fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw UpdateError.checkpointUnavailable }
        var renamed = false
        defer {
            close(fd)
            if !renamed { unlinkat(dir, name, 0) }
        }
        try validate(fd, type: S_IFREG, permissions: 0o600)
        try bytes.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { throw UpdateError.checkpointUnavailable }
            var offset = 0
            while offset < buffer.count {
                let n = Darwin.write(fd, base.advanced(by: offset), buffer.count - offset)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw UpdateError.checkpointUnavailable }
                offset += n
            }
        }
        guard fcntl(fd, F_FULLFSYNC) == 0 else { throw UpdateError.checkpointUnavailable }
        let status = provision ? renameatx_np(dir, name, dir, Self.file, UInt32(RENAME_EXCL)) :
            renameat(dir, name, dir, Self.file)
        guard status == 0 else { throw UpdateError.checkpointUnavailable }
        renamed = true
        // Do not return an installable release if directory persistence fails.
        guard fsync(dir) == 0, fcntl(dir, F_FULLFSYNC) == 0 else { throw UpdateError.checkpointUnavailable }
    }
}

extension UpdateAvailability {
    var authenticatedCheckpoint: ManifestCheckpoint {
        switch self {
        case .upToDate(let c), .noInstallableUpdate(let c), .requiresNewerOS(_, let c): return c
        case .available(let r): return r.checkpoint
        }
    }
}

/// Internal only: policy and rooted directory must be wired by a trusted host.
/// Network callers cannot access first-use setup or choose a product/channel.
struct PersistentReleaseVerifier {
    private let store: PersistentCheckpointStore
    private let policy: (CheckpointState) throws -> UpdatePolicy
    init(directory: URL, policy: @escaping (CheckpointState) throws -> UpdatePolicy) {
        store = PersistentCheckpointStore(directory: directory)
        self.policy = policy
    }
    /// Explicit setup for an isolated new installation. The caller must have
    /// established first-use independently of filesystem absence.
    func provision(envelope: Data, now: Int64) throws {
        let result = try policy(.firstUse).verify(envelope: envelope, now: now)
        let record = try CheckpointRecord(result.authenticatedCheckpoint, now: now)
        try store.withLock(provision: true) { dir in
            try store.writeRecord(record, dir: dir, provision: true)
        }
    }
    func check(envelope: Data, now: Int64) throws -> UpdateAvailability {
        try store.withLock { dir in
            let previous = try store.readRecord(dir)
            let time = try previous.effectiveTime(now)
            let result = try policy(.loaded(previous.checkpoint())).verify(envelope: envelope, now: time)
            let next = try CheckpointRecord(result.authenticatedCheckpoint, now: time)
            try store.writeRecord(next, dir: dir)
            return result
        }
    }
    /// Only run a future trusted install step while the same lock pins the
    /// exact checkpoint and freshness. This is not a shipping installer.
    func withCurrent<T>(_ candidate: VerifiedRelease, now: Int64, _ body: () throws -> T) throws -> T {
        try store.withLock { dir in
            let current = try store.readRecord(dir)
            let checkpoint = try current.checkpoint()
            let activePolicy = try policy(.loaded(checkpoint))
            guard activePolicy.canCheck, activePolicy.keyID == checkpoint.keyID else { throw UpdateError.unsupportedBuild }
            guard candidate.checkpoint == checkpoint else { throw UpdateError.replayedManifest }
            let time = try current.effectiveTime(now)
            guard candidate.isFresh(at: time) else { throw UpdateError.invalidValidity }
            try activePolicy.revalidate(candidate, now: time)
            try store.writeRecord(CheckpointRecord(checkpoint, now: time), dir: dir)
            return try body()
        }
    }
}
