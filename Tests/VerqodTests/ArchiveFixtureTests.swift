import XCTest
import Foundation
import CryptoKit
import AppleArchive
import System
import Darwin
@testable import Verqod

final class ArchiveFixtureTests: XCTestCase {
    private struct Entry {
        let path: String; let type: ArchiveHeader.EntryType; let mode: UInt64; let data: Data?; let extra: Bool; let target: String?
        init(_ path: String, _ type: ArchiveHeader.EntryType, mode: UInt64 = 0o755, data: Data? = nil, extra: Bool = false, target: String? = nil) {
            self.path = path; self.type = type; self.mode = mode; self.data = data; self.extra = extra; self.target = target
        }
    }
    private let root = "Fixture.app"
    private func fixture(_ entries: [Entry]) throws -> Data {
        let fm = FileManager.default
        let folder = fm.temporaryDirectory.appendingPathComponent("aar-fixture-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]); defer { try? fm.removeItem(at: folder) }
        let url = folder.appendingPathComponent("fixture.aar")
        guard let byte = ArchiveByteStream.fileStream(path: FilePath(url.path), mode: .writeOnly, options: [.create, .exclusiveCreate], permissions: FilePermissions(rawValue: 0o600)),
              let encoder = ArchiveStream.encodeStream(writingTo: byte, threadCount: 1) else { throw ArchiveError.ioError }
        for e in entries {
            let h = ArchiveHeader()
            h.append(.string(key: ArchiveHeader.FieldKey("PAT"), value: e.path))
            h.append(.uint(key: ArchiveHeader.FieldKey("TYP"), value: UInt64(e.type.rawValue)))
            h.append(.uint(key: ArchiveHeader.FieldKey("MOD"), value: e.mode))
            if e.extra { h.append(.uint(key: ArchiveHeader.FieldKey("UID"), value: 0)) }
            if let target = e.target { h.append(.string(key: ArchiveHeader.FieldKey("LNK"), value: target)) }
            if let data = e.data { h.append(.blob(key: ArchiveHeader.FieldKey("DAT"), size: UInt64(data.count))) }
            try encoder.writeHeader(h)
            if let data = e.data, !data.isEmpty { try data.withUnsafeBytes { try encoder.writeBlob(key: ArchiveHeader.FieldKey("DAT"), from: $0) } }
        }
        try encoder.close(); try byte.close(); return try Data(contentsOf: url)
    }
    private func signed(_ bytes: Data) throws -> (UpdatePolicy, Data) {
        let key = Curve25519.Signing.PrivateKey()
        let policy = try UpdatePolicy(product: "test.example.fixture", channel: "stable", officialBuild: true,
           publicKey: key.publicKey.rawRepresentation, installedVersion: "0.5.0", installedBuild: 5, runningOS: "14.4.0",
           releaseBase: "https://fixture.example/releases/", assetPrefix: "Fixture-", assetExtension: "aar", minimumSequence: 1, checkpoint: .firstUse)
        let m = ReleaseManifest(product: "test.example.fixture", channel: "stable", version: "0.6.0", build: 6, sequence: 10,
            issuedAt: 1_799_999_900, expiresAt: 1_800_000_900, minimumOS: "14.0.0", assetURL: "https://fixture.example/releases/v0.6.0/Fixture-0.6.0.aar", assetSize: UInt64(bytes.count), sha256: SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined())
        let payload = try m.canonicalBytes()
        let envelope = SignedEnvelope(keyID: policy.keyID, payload: payload, signature: try key.signature(for: ReleaseManifest.signingBytes(payload)))
        return (policy, try envelope.canonicalBytes())
    }
    private func checked(_ bytes: Data) throws -> CheckedArchive {
        let (policy, envelope) = try signed(bytes)
        guard case .available(let release) = try policy.verify(envelope: envelope, now: 1_800_000_000) else { throw UpdateError.invalidManifest }
        return try ArchiveIntegrity.verify(bytes, for: release, now: 1_800_000_000)
    }
    private func decode(_ entries: [Entry], limits: ArchiveLimits = .fixture) throws -> ValidatedArchive {
        try AARFixtureReader.read(checked: checked(fixture(entries)), root: root, limits: limits, now: 1_800_000_000)
    }
    private var basic: [Entry] { [Entry(root, .directory), Entry(root + "/Contents", .directory), Entry(root + "/Contents/fixture.txt", .regularFile, mode: 0o644, data: Data("hello".utf8))] }
    func testSameVolumeStageRejectsModifiedOrExtraArchiveContents() throws {
        let fm=FileManager.default
        let parent=fm.temporaryDirectory.appendingPathComponent("same-volume-stage-" + UUID().uuidString)
        try fm.createDirectory(at:parent,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer {try? fm.removeItem(at:parent)}
        let canonical=parent.resolvingSymlinksInPath()
        let installed=canonical.appendingPathComponent("Current.app")
        try fm.createDirectory(at:installed,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        let archive=try decode(basic)
        let stage=try FixtureStage.createSameVolume(from:archive,installed:installed,product:"test.example")
        XCTAssertEqual(stage.root.deletingLastPathComponent().standardizedFileURL.path,canonical.standardizedFileURL.path)
        try stage.verifyExactContents(archive)
        let file=stage.appendingPathComponent("Contents/fixture.txt")
        try Data("wrong".utf8).write(to:file)
        XCTAssertThrowsError(try stage.verifyExactContents(archive))
        try Data("hello".utf8).write(to:file)
        try stage.verifyExactContents(archive)
        let added=stage.appendingPathComponent("Contents/extra.txt")
        try Data([1]).write(to:added)
        XCTAssertThrowsError(try stage.verifyExactContents(archive))
        try fm.removeItem(at:added)
        try fm.removeItem(at:file)
        try fm.createSymbolicLink(at:file,withDestinationURL:installed)
        XCTAssertThrowsError(try stage.verifyExactContents(archive))
    }
    func testRetainedTerminalBundleRenameRequiresExactIdentityAndDoesNotDelete() throws {
        let fm=FileManager.default
        let parent=fm.temporaryDirectory.appendingPathComponent("terminal-stage-"+UUID().uuidString).resolvingSymlinksInPath()
        try fm.createDirectory(at:parent,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? fm.removeItem(at:parent)}
        let app=parent.appendingPathComponent("Current.app")
        try fm.createDirectory(at:app,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        let stage=try FixtureStage.createSameVolume(from:decode(basic),installed:app,product:"test.example")
        let original=try stage.verifiedAppURL()
        var node=stat();XCTAssertEqual(lstat(original.path,&node),0)
        XCTAssertThrowsError(try stage.retireRetainedBundle(expectedDevice:UInt64(node.st_dev),expectedInode:UInt64(node.st_ino)+1))
        XCTAssertTrue(fm.fileExists(atPath:original.path))
        let retired=try stage.retireRetainedBundle(expectedDevice:UInt64(node.st_dev),expectedInode:UInt64(node.st_ino))
        XCTAssertNotEqual(retired.pathExtension,"app")
        XCTAssertFalse(fm.fileExists(atPath:original.path))
        XCTAssertEqual(try Data(contentsOf:retired.appendingPathComponent("Contents/fixture.txt")),Data("hello".utf8))
    }

    func testNativeAARRoundTripAndPrivateStage() throws {
        let decoded = try decode(basic)
        XCTAssertEqual(decoded.entries.count, 3)
        let stage = try FixtureStage.create(from: decoded)
        defer { try? FileManager.default.removeItem(at: stage.root) }
        XCTAssertEqual(try Data(contentsOf: stage.appendingPathComponent("Contents/fixture.txt")), Data("hello".utf8))
        let attrs = try FileManager.default.attributesOfItem(atPath: stage.root.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o700)
    }
    func testRejectsPathTraversalAbsoluteAndWrongRoot() throws {
        for path in ["../outside", "/tmp/outside", root + "/Contents/../../outside", root + "-evil/Contents/file", root + "/Contents//file", root + "/Contents/./file", root + "/Contents/\\evil", root + "/Contents/evil%2ffile"] {
            XCTAssertThrowsError(try decode(basic + [Entry(path, .regularFile, mode: 0o644, data: Data([1]))]), path)
        }
    }
    func testRejectsCaseCollisionDuplicatesAndMissingParent() throws {
        for path in [root + "/Contents/fixture.txt", root + "/Contents/FIXTURE.TXT", root + "/Missing/file", root + "/contents/other"] {
            XCTAssertThrowsError(try decode(basic + [Entry(path, .regularFile, mode: 0o644, data: Data([1]))]), path)
        }
    }
    func testRejectsUnknownMetadataAndUnsafeMode() throws {
        XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/suid", .regularFile, mode: 0o4755, data: Data([1]))]))
        XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/uid", .regularFile, mode: 0o644, data: Data([1]), extra: true)]))
        XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/fifo", .fifo, mode: 0o644)]))
        XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/link", .link, mode: 0o755)]))
    }
    func testRejectsEntryAndTotalSizeCaps() throws {
        XCTAssertThrowsError(try decode(basic, limits: ArchiveLimits(maximumEntries: 2, maximumFileBytes: 10, maximumTotalBytes: 10)))
        XCTAssertThrowsError(try decode(basic, limits: ArchiveLimits(maximumEntries: 10, maximumFileBytes: 4, maximumTotalBytes: 10)))
        XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/more", .regularFile, mode: 0o644, data: Data("world".utf8))], limits: ArchiveLimits(maximumEntries: 10, maximumFileBytes: 10, maximumTotalBytes: 9)))
    }

    func testAFileThatNeedsSeveralPiecesIsReadExactly() throws {
        let data=Data(repeating:0x53,count:17*1024*1024)
        let entries=[Entry(root,.directory),Entry(root+"/binary",.regularFile,mode:0o755,data:data)]
        let bytes=try fixture(entries)
        let result=try AARFixtureReader.read(checked:checked(bytes),root:root,limits:.production,now:1_800_000_000)
        XCTAssertEqual(result.entries.last?.content,.file(size:data.count,sha256:sha256Hex(data)))
        XCTAssertEqual(try result.data(of:root+"/binary",maximum:data.count),data)
        XCTAssertNil(try result.data(of:root+"/binary",maximum:data.count-1))
    }

    /// Stands in for a process that kept the file open while it still had a name.
    func testBytesChangedAfterTheirHashWasTakenAreNotDecoded() throws {
        let good = try fixture(basic), checked = try checked(good).onDisk()
        XCTAssertNoThrow(try AARFixtureReader.read(checked: checked, root: root, now: 1_800_000_000))
        let position = try XCTUnwrap(good.range(of: Data("hello".utf8))).lowerBound
        checked.file.overwriteForTest(at: position, with: Data("jello".utf8))
        XCTAssertThrowsError(try AARFixtureReader.read(checked: checked, root: root, now: 1_800_000_000)) { XCTAssertEqual($0 as? FixtureArchiveError, .invalidFormat) }
        // Changed between the check and the unpacking.
        let later = try self.checked(good).onDisk(), archive = try AARFixtureReader.read(checked: later, root: root, now: 1_800_000_000)
        later.file.overwriteForTest(at: position, with: Data("jello".utf8))
        XCTAssertThrowsError(try FixtureStage.create(from: archive))
    }
    func testSignedTrailingGarbageIsRejected() throws {
        let bytes = try fixture(basic)
        let extended = bytes + Data([0xFE, 0xED, 0xFA, 0xCE, 0x01, 0x02, 0x03, 0x04])
        XCTAssertThrowsError(try AARFixtureReader.read(checked: checked(extended), root: root, limits: .fixture, now: 1_800_000_000))
    }
    func testTruncatedArchiveDoesNotDecodeAsValid() throws {
        let bytes = try fixture(basic)
        XCTAssertThrowsError(try AARFixtureReader.read(checked: checked(Data(bytes.dropLast(3))), root: root, limits: .fixture, now: 1_800_000_000)) { XCTAssertEqual($0 as? FixtureArchiveError, .invalidFormat) }
    }


    /// The usual layout of an embedded framework.
    private var framework: [Entry] {
        let base = root + "/Contents/Kit.framework"
        return basic + [Entry(base, .directory), Entry(base + "/Kit", .link, target: "Versions/Current/Kit"),
                        Entry(base + "/Resources", .link, target: "Versions/Current/Resources"), Entry(base + "/Versions", .directory),
                        Entry(base + "/Versions/A", .directory), Entry(base + "/Versions/A/Kit", .regularFile, data: Data("code".utf8)),
                        Entry(base + "/Versions/A/Resources", .directory),
                        Entry(base + "/Versions/A/Resources/a.txt", .regularFile, mode: 0o644, data: Data("text".utf8)),
                        Entry(base + "/Versions/Current", .link, target: "A")]
    }
    func testFrameworkLinksAreStagedExactly() throws {
        let archive = try decode(framework), stage = try FixtureStage.create(from: archive), fm = FileManager.default
        defer { try? fm.removeItem(at: stage.root) }
        let kit = stage.appendingPathComponent("Contents/Kit.framework")
        XCTAssertEqual(try Data(contentsOf: kit.appendingPathComponent("Kit")), Data("code".utf8))
        XCTAssertEqual(try Data(contentsOf: kit.appendingPathComponent("Resources/a.txt")), Data("text".utf8))
        let link = kit.appendingPathComponent("Versions/Current")
        XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: link.path), "A")
        // Another target, a real folder instead of the link, or a missing link.
        for change in [{ try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "./A") }, { try fm.copyItem(at: kit.appendingPathComponent("Versions/A"), to: link) }, {}] {
            try fm.removeItem(at: link); try change()
            XCTAssertThrowsError(try stage.verifyExactContents(archive))
            if !fm.fileExists(atPath: link.path) { try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "A") }
        }
        try stage.verifyExactContents(archive)
    }
    func testAFailedStageWithLinksIsRemoved() throws {
        let archive = try decode(framework)
        var created: URL?
        XCTAssertThrowsError(try FixtureStage.create(from: archive, failAfterEntries: archive.entries.count, onFixtureCreated: { created = $0 }))
        XCTAssertFalse(FileManager.default.fileExists(atPath: try XCTUnwrap(created).path))
    }
    func testLinksThatCouldLeaveTheirFrameworkAreRefused() throws {
        let kit = root + "/Contents/Kit.framework"
        for target in ["/etc/hosts", "..", "../fixture.txt", "Versions/../../fixture.txt", "./Kit", "", "Versions/", "Versions//A", "Missing", "Versions/A/Kit/more", "Loop",
                       "Versions/A/Loop", "a\nb"] {
            XCTAssertThrowsError(try decode(framework + [Entry(kit + "/Loop", .link, target: target)]), target)
        }
        // Loops over several links, and links outside a framework.
        XCTAssertThrowsError(try decode(framework + [Entry(kit + "/One", .link, target: "Two"), Entry(kit + "/Two", .link, target: "One")]))
        XCTAssertThrowsError(try decode(framework + [Entry(root + "/Contents/link", .link, target: "fixture.txt")]))
        XCTAssertThrowsError(try decode(framework + [Entry(root + "/link.framework", .link, target: "Contents")]))
        XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/.framework", .directory), Entry(root + "/Contents/.framework/a", .regularFile, data: Data()),
                                                 Entry(root + "/Contents/.framework/b", .link, target: "a")]))
        // Nothing may be stored below a link, and a link has no other fields.
        XCTAssertThrowsError(try decode(framework + [Entry(kit + "/Resources/b.txt", .regularFile, mode: 0o644, data: Data([1]))]))
        XCTAssertThrowsError(try decode(framework + [Entry(kit + "/Other", .link, mode: 0o644, target: "Versions")]))
        XCTAssertThrowsError(try decode(framework + [Entry(kit + "/Other", .link, data: Data([1]), target: "Versions")]))
        XCTAssertThrowsError(try decode(framework + [Entry(kit + "/versions", .link, target: "Versions")]), "same name to the disk")
    }

    func testEmptyFileAndNonASCIIPath() throws {
        let result = try decode(basic + [Entry(root + "/Contents/empty", .regularFile, mode: 0o644, data: Data())])
        XCTAssertEqual(result.entries.last?.content, .file(size: 0, sha256: sha256Hex(Data())))
        // The Kelvin sign is stored as a plain K, so it is not the name it seems to be.
        XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/\u{212A}elvin", .regularFile, mode: 0o644, data: Data([1]))]))
    }
    func testOrdinaryNamesInAnyLanguageReachTheDiskUnchanged() throws {
        let names = ["icon@2x.png", "a+b (1), 'c' & d!.txt", "Türkçe.txt", "日本語.strings", "e\u{301}.txt", "🎉.png", String(repeating: "x", count: 255)]
        let archive = try decode(basic + names.map { Entry(root + "/Contents/" + $0, .regularFile, mode: 0o644, data: Data($0.utf8)) })
        let stage = try FixtureStage.create(from: archive)
        defer { try? FileManager.default.removeItem(at: stage.root) }
        for name in names { XCTAssertEqual(try Data(contentsOf: stage.appendingPathComponent("Contents/" + name)), Data(name.utf8), name) }
    }
    func testMisleadingNamesAreRefused() throws {
        for name in ["a:b", "a%b", "a\nb", "a\u{202E}gnp.exe", "a\u{200B}b", "\u{FEFF}a", "\u{E000}", "end.", "end ", String(repeating: "x", count: 256),
                     "e\u{301}\u{E9}"] {
            XCTAssertThrowsError(try decode(basic + [Entry(root + "/Contents/" + name, .regularFile, mode: 0o644, data: Data([1]))]), name.debugDescription)
        }
        // The test's archive writer would cut this name short.
        XCTAssertFalse(AARFixtureReader.validComponent("a\u{0}b"))
        // The same name to a Mac disk, spelled in two ways.
        for (one, two) in [("\u{E9}", "e\u{301}"), ("\u{C9}", "e\u{301}"), ("Ü", "ü"), ("Σ", "ς")] {
            let entries = [one, two].map { Entry(root + "/Contents/" + $0, .regularFile, mode: 0o644, data: Data([1])) }
            XCTAssertThrowsError(try decode(basic + entries), "\(one) \(two)")
        }
    }
    func testAdHocSignedBundleRemainsValidAfterNativeAARStaging() throws {
        let fm = FileManager.default
        let folder = fm.temporaryDirectory.appendingPathComponent("signed-aar-fixture-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]); defer { try? fm.removeItem(at: folder) }
        let app = folder.appendingPathComponent(root), contents = app.appendingPathComponent("Contents"), macOS = contents.appendingPathComponent("MacOS")
        try fm.createDirectory(at: macOS, withIntermediateDirectories: true)
        let executable = macOS.appendingPathComponent("Fixture")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: executable)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
        let identity = "test.example.fixture"
        let info: [String: Any] = ["CFBundleIdentifier":identity,"CFBundleExecutable":"Fixture","CFBundlePackageType":"APPL","CFBundleVersion":"1","CFBundleShortVersionString":"0.1.0"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
        let signing = Process(); signing.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        signing.arguments = ["--force", "--sign", "-", "--identifier", identity, app.path]
        signing.standardOutput = FileHandle.nullDevice; signing.standardError = FileHandle.nullDevice
        try signing.run(); signing.waitUntilExit(); XCTAssertEqual(signing.terminationStatus, 0)
        let requirement = "identifier \"\(identity)\""
        XCTAssertTrue(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: requirement))
        var entries = [Entry(root, .directory)]
        let subpaths = try fm.subpathsOfDirectory(atPath: app.path).sorted()
        for path in subpaths {
            let url = app.appendingPathComponent(path)
            let attr = try fm.attributesOfItem(atPath: url.path)
            if attr[.type] as? FileAttributeType == .typeDirectory { entries.append(Entry(root + "/" + path, .directory)) }
            else {
                guard attr[.type] as? FileAttributeType == .typeRegular else { return XCTFail("Synthetic bundle contains unsupported file type") }
                let perm = (attr[.posixPermissions] as? NSNumber)?.uint64Value ?? 0
                entries.append(Entry(root + "/" + path, .regularFile, mode: (perm & 0o111) != 0 ? 0o755 : 0o644, data: try Data(contentsOf: url)))
            }
        }
        let decoded = try decode(entries)
        let stage = try FixtureStage.create(from: decoded); defer { try? fm.removeItem(at: stage.root) }
        XCTAssertTrue(BundleSignatureProbe.checkStrictIntegrity(at: stage.root.appendingPathComponent(root), requirement: requirement))
        // This is an ad hoc fixture only, not Developer ID / Gatekeeper / notarization proof.
    }


    func testInjectedStageFailureRemovesOnlyCreatedFixtureEntries() throws {
        let decoded = try decode(basic)
        var created: URL?
        XCTAssertThrowsError(try FixtureStage.create(from: decoded, failAfterEntries: 2, onFixtureCreated: { created = $0 }))
        let url = try XCTUnwrap(created)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }
    func testStageIdentityChangeIsRejected() throws {
        let stage = try FixtureStage.create(from: decode(basic))
        let fm = FileManager.default
        let old = stage.root.deletingLastPathComponent().appendingPathComponent("saved-fixture-" + UUID().uuidString)
        defer { try? fm.removeItem(at: stage.root); try? fm.removeItem(at: old) }
        XCTAssertEqual(try stage.verifiedAppURL().lastPathComponent, root)
        try fm.moveItem(at: stage.root, to: old)
        try fm.createSymbolicLink(at: stage.root, withDestinationURL: old)
        XCTAssertThrowsError(try stage.verifiedAppURL())
    }
    func testSignedManifestThroughBoundedTransportToPrivateStage() async throws {
        let archive = try fixture(basic)
        let (policy, envelope) = try signed(archive)
        PipelineProtocol.set(manifest: envelope, archive: archive)
        let spec = try DownloadSpec(endpoint: "https://fixture.example/manifest", maximumBytes: 96 * 1024, expectedBytes: nil, redirectHosts: [])
        let result = try await NativeTransport.fetchVerifiedManifest(spec: spec, policy: policy, clock: { 1_800_000_000 }, protocolClasses: [PipelineProtocol.self])
        guard case .available(let release) = result else { return XCTFail("Expected new signed release") }
        let checked = try await NativeTransport.fetchCheckedArchive(for: release, redirectHosts: [], clock: { 1_800_000_000 }, protocolClasses: [PipelineProtocol.self])
        let decoded = try AARFixtureReader.read(checked: checked, root: root, now: 1_800_000_000)
        let stage = try FixtureStage.create(from: decoded)
        defer { try? FileManager.default.removeItem(at: stage.root) }
        XCTAssertEqual(try Data(contentsOf: stage.appendingPathComponent("Contents/fixture.txt")), Data("hello".utf8))
    }
    func testTamperedDownloadCannotReachArchiveParser() async throws {
        let archive = try fixture(basic)
        let (policy, envelope) = try signed(archive)
        var tampered = archive; tampered[tampered.startIndex] ^= 1
        PipelineProtocol.set(manifest: envelope, archive: tampered)
        guard case .available(let release) = try policy.verify(envelope: envelope, now: 1_800_000_000) else { return XCTFail("Expected release") }
        do { _ = try await NativeTransport.fetchCheckedArchive(for: release, redirectHosts: [], clock: { 1_800_000_000 }, protocolClasses: [PipelineProtocol.self]); XCTFail("Tampered archive accepted") }
        catch { XCTAssertEqual(error as? UpdateError, .archiveMismatch) }
    }
}

private final class PipelineProtocol: URLProtocol {
    private static let lock = NSLock()
    private static var manifest = Data(), archive = Data()
    static func set(manifest: Data, archive: Data) { lock.lock(); defer { lock.unlock() }; self.manifest = manifest; self.archive = archive }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, url.scheme == "https", url.host == "fixture.example" else { client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL)); return }
        Self.lock.lock()
        let data: Data?
        switch url.path {
        case "/manifest": data = Self.manifest
        case "/releases/v0.6.0/Fixture-0.6.0.aar": data = Self.archive
        default: data = nil
        }
        Self.lock.unlock()
        guard let data else { client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist)); return }
        let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Length": String(data.count)])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
