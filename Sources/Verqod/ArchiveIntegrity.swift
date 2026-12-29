import Foundation

/// Bytes matching a verified release's signed digest. This is NOT an inspected/extracted or code-signed app.
public struct CheckedArchive: Sendable {
    public let release: VerifiedRelease
    public let payload: Data
    fileprivate init(release: VerifiedRelease, payload: Data) {
        self.release = release; self.payload = payload
    }
}

/// The same evidence for an archive that stays on disk. Its size and hash
/// were taken while the private copy was written; the reader checks them again.
struct CheckedArchiveFile: Sendable {
    let release: VerifiedRelease
    let file: PrivateFile
    fileprivate init(release: VerifiedRelease, file: PrivateFile) { self.release = release; self.file = file }
}
extension CheckedArchive {
    func onDisk() throws -> CheckedArchiveFile { CheckedArchiveFile(release: release, file: try .copy(of: payload)) }
}

public enum ArchiveIntegrity {
    static func verify(_ file: PrivateFile, for release: VerifiedRelease, now: Int64) throws -> CheckedArchiveFile {
        guard release.isFresh(at: now) else { throw UpdateError.invalidValidity }
        guard UInt64(file.size) == release.manifest.assetSize, file.sha256 == release.manifest.sha256 else { throw UpdateError.archiveMismatch }
        return CheckedArchiveFile(release: release, file: file)
    }

    /// Bounded in-memory verifier for small archives. Callers must not concurrently mutate external backing storage.
    public static func verify(_ bytes: Data, for release: VerifiedRelease, now: Int64) throws -> CheckedArchive {
        guard release.isFresh(at: now) else { throw UpdateError.invalidValidity }
        guard UInt64(bytes.count) == release.manifest.assetSize, !bytes.isEmpty else { throw UpdateError.archiveMismatch }
        // Copy before hashing; never return a mapped/mutable external backing store as verified bytes.
        let snapshot = try bytes.withUnsafeBytes { raw -> Data in
            guard let base = raw.baseAddress, raw.count > 0, UInt64(raw.count) == release.manifest.assetSize else { throw UpdateError.archiveMismatch }
            return Data(bytes: base, count: raw.count)
        }
        guard sha256Hex(snapshot) == release.manifest.sha256 else { throw UpdateError.archiveMismatch }
        return CheckedArchive(release: release, payload: snapshot)
    }
}
