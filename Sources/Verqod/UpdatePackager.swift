import Foundation
import AppleArchive
import CryptoKit
import System
import Darwin

/// Why `verqod pack` did not write an archive.
package enum PackagingError: Error, Equatable, CustomStringConvertible {
    case unreadable(String)
    case doctorFoundProblems(DiagnosticReport)
    case archiveRefused
    case outputExists(String)
    case writeFailed

    package var description: String {
        switch self {
        case .unreadable(let path): return "\(path) can't be read, or is not a regular file or folder."
        case .doctorFoundProblems: return "Verqod would refuse this app, so no archive was written."
        case .archiveRefused: return "Verqod's own reader refuses the archive, so it was not written."
        case .outputExists(let name): return "\(name) already exists. A published version must never change, so nothing was overwritten."
        case .writeFailed: return "The archive could not be written."
        }
    }
}

/// What a release manifest needs to know about a finished archive.
package struct PackagedUpdate: Codable, Equatable, Sendable {
    package let file: String
    package let version: String
    package let build: UInt64
    package let size: UInt64
    package let sha256: String
    /// The only address the engine accepts for this version.
    package let url: String
}

/// Writes the update archive for a finished, signed app.
///
/// A developer tool: it signs nothing, needs no key and gives no permission to
/// install. Before writing, it reads the archive back with the engine's reader,
/// unpacks it to a private temporary folder and runs doctor on that copy.
package enum UpdatePackager {
    struct Item: Equatable { let path: String, content: ValidatedArchive.Content, mode: UInt16 }

    package static func pack(app input: URL, into folder: URL, ownLoader: Bool = false) throws -> PackagedUpdate {
        let app = input.standardizedFileURL
        let items: [Item]
        do { items = try contents(of: app) } catch {
            // Some links, special files and oversized apps end here. Doctor names them.
            let report = IntegrationDiagnostics.inspect(app: app, ownLoader: ownLoader)
            throw report.hasFailure ? PackagingError.doctorFoundProblems(report) : error
        }
        let bytes = try archive(items)
        let (config, size) = try inspectUnpackedCopy(of: bytes, items: items, ownLoader: ownLoader)
        guard let version = config["HostVersion"] as? String, let build = config["HostBuild"] as? UInt64,
              let prefix = config["AssetPrefix"] as? String, let base = config["ReleaseBase"] as? String else { throw PackagingError.archiveRefused }
        let name = prefix + version + ".aar"
        try write(bytes, to: folder.appendingPathComponent(name))
        return PackagedUpdate(file: name, version: version, build: build, size: size, sha256: sha256Hex(bytes), url: base + "v" + version + "/" + name)
    }

    /// Reads every item once. Parents come before their contents, and order does not depend on the disk.
    static func contents(of app: URL) throws -> [Item] {
        let root = app.lastPathComponent
        var items: [Item] = [], total = 0
        func visit(_ url: URL, _ path: String) throws {
            var node = stat()
            guard lstat(url.path, &node) == 0 else { throw PackagingError.unreadable(path) }
            switch node.st_mode & S_IFMT {
            case S_IFDIR:
                items.append(Item(path: path, content: .folder, mode: 0o755))
                guard items.count <= ArchiveLimits.production.maximumEntries,
                      let names = try? FileManager.default.contentsOfDirectory(atPath: url.path) else { throw PackagingError.unreadable(path) }
                for name in names.sorted() { try visit(url.appendingPathComponent(name), path + "/" + name) }
            case S_IFREG:
                total += Int(node.st_size)
                guard total <= ArchiveLimits.production.maximumTotalBytes, let data = read(url, expecting: node) else { throw PackagingError.unreadable(path) }
                items.append(Item(path: path, content: .file(data), mode: node.st_mode & 0o111 != 0 ? 0o755 : 0o644))
            case S_IFLNK:
                guard let target = try? FileManager.default.destinationOfSymbolicLink(atPath: url.path),
                      AARFixtureReader.validLink(path.split(separator: "/").map(String.init), target: target) else { throw PackagingError.unreadable(path) }
                items.append(Item(path: path, content: .link(target), mode: 0o755))
            default: throw PackagingError.unreadable(path)
            }
        }
        try visit(app, root)
        return items
    }

    /// The file that was just examined, not one swapped in afterwards.
    private static func read(_ url: URL, expecting node: stat) -> Data? {
        let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var now = stat()
        guard fstat(descriptor, &now) == 0, now.st_ino == node.st_ino, now.st_dev == node.st_dev,
              let data = try? handle.readToEnd() ?? Data(), data.count == Int(node.st_size) else { return nil }
        return data
    }

    /// Uncompressed Apple Archive with exactly the fields the engine's reader allows.
    static func archive(_ items: [Item]) throws -> Data {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("verqod-pack-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("update.aar")
        guard let stream = ArchiveByteStream.fileStream(path: FilePath(file.path), mode: .writeOnly, options: [.create, .exclusiveCreate],
                                                        permissions: FilePermissions(rawValue: 0o600)) else { throw PackagingError.writeFailed }
        var streamOpen = true
        defer { if streamOpen { try? stream.close() } }
        guard let encoder = ArchiveStream.encodeStream(writingTo: stream, threadCount: 1) else { throw PackagingError.writeFailed }
        var encoderOpen = true
        defer { if encoderOpen { try? encoder.close() } }
        let content = ArchiveHeader.FieldKey("DAT")
        for item in items {
            let type: ArchiveHeader.EntryType
            switch item.content { case .folder: type = .directory; case .file: type = .regularFile; case .link: type = .link }
            let header = ArchiveHeader()
            header.append(.string(key: ArchiveHeader.FieldKey("PAT"), value: item.path))
            header.append(.uint(key: ArchiveHeader.FieldKey("TYP"), value: UInt64(type.rawValue)))
            header.append(.uint(key: ArchiveHeader.FieldKey("MOD"), value: UInt64(item.mode)))
            if case .file(let data) = item.content { header.append(.blob(key: content, size: UInt64(data.count))) }
            if case .link(let target) = item.content { header.append(.string(key: ArchiveHeader.FieldKey("LNK"), value: target)) }
            try encoder.writeHeader(header)
            if case .file(let data) = item.content, !data.isEmpty { try data.withUnsafeBytes { try encoder.writeBlob(key: content, from: $0) } }
        }
        encoderOpen = false
        try encoder.close()
        streamOpen = false
        try stream.close()
        return try Data(contentsOf: file)
    }

    /// Reads the archive as the engine will. The throwaway key only satisfies
    /// the reader, which accepts nothing without a verified manifest.
    static func readBack(_ bytes: Data, root: String) throws -> ValidatedArchive {
        do {
            let key = Curve25519.Signing.PrivateKey(), now = Int64(Date().timeIntervalSince1970), base = "https://local.example/"
            let policy = try UpdatePolicy(product: "local.example", channel: "stable", officialBuild: true, publicKey: key.publicKey.rawRepresentation,
                                          installedVersion: "0.0.1", installedBuild: 1, runningOS: "14.0.0", releaseBase: base, assetPrefix: "a",
                                          assetExtension: "aar", maximumArchiveSize: 128 * 1024 * 1024, minimumSequence: 1, checkpoint: .firstUse)
            let payload = try ReleaseManifest(product: "local.example", channel: "stable", version: "0.0.2", build: 2, sequence: 1, issuedAt: now,
                                              expiresAt: now + 3600, minimumOS: "14.0.0", assetURL: base + "v0.0.2/a0.0.2.aar",
                                              assetSize: UInt64(bytes.count), sha256: sha256Hex(bytes)).canonicalBytes()
            let envelope = try SignedEnvelope(keyID: policy.keyID, payload: payload,
                                              signature: key.signature(for: ReleaseManifest.signingBytes(payload))).canonicalBytes()
            guard case .available(let release) = try policy.verify(envelope: envelope, now: now) else { throw PackagingError.archiveRefused }
            return try AARFixtureReader.read(checked: ArchiveIntegrity.verify(bytes, for: release, now: now), root: root, limits: .production, now: now)
        } catch { throw PackagingError.archiveRefused }
    }

    private static func inspectUnpackedCopy(of bytes: Data, items: [Item], ownLoader: Bool) throws -> (config: [String: Any], size: UInt64) {
        let parsed = try readBack(bytes, root: items[0].path)
        guard parsed.entries.map({ Item(path: $0.path, content: $0.content, mode: $0.mode) }) == items,
              bytes.count <= ArchiveLimits.production.maximumTotalBytes else { throw PackagingError.archiveRefused }
        let stage = try FixtureStage.create(from: parsed)
        defer { try? FileManager.default.removeItem(at: stage.root) }
        try stage.verifyExactContents(parsed)
        let copy = try stage.verifiedAppURL()
        let report = IntegrationDiagnostics.inspect(app: copy, ownLoader: ownLoader)
        guard !report.hasFailure, report.findings.contains(where: { $0.id == "engine" && $0.status == .pass }) else {
            throw PackagingError.doctorFoundProblems(report)
        }
        guard let data = try? Data(contentsOf: copy.appendingPathComponent("Contents/Info.plist")),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let config = plist["VerqodConfiguration"] as? [String: Any] else { throw PackagingError.archiveRefused }
        return (config, UInt64(bytes.count))
    }

    static func write(_ bytes: Data, to file: URL) throws {
        let descriptor = open(file.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o644)
        guard descriptor >= 0 else { throw errno == EEXIST ? PackagingError.outputExists(file.lastPathComponent) : PackagingError.writeFailed }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        do { try handle.write(contentsOf: bytes); try handle.synchronize() }
        catch { unlink(file.path); throw PackagingError.writeFailed }
    }
}
