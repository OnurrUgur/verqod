import XCTest
@testable import Verqod

final class UpdatePackagerTests: XCTestCase {
    private var folder: URL!, app: URL!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("pack-" + UUID().uuidString)
        app = folder.appendingPathComponent("Demo.app")
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents/Resources/Empty"), withIntermediateDirectories: true)
        try add("Contents/Info.plist", "plist", 0o600)
        try add("Contents/MacOS/Demo", "program", 0o700)
        try add("Contents/Resources/empty.txt", "", 0o644)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

    private func add(_ path: String, _ text: String, _ mode: Int) throws {
        let file = app.appendingPathComponent(path)
        try Data(text.utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: file.path)
    }

    func testArchiveReadsBackWithTheEnginesReaderAndNormalPermissions() throws {
        let items = try UpdatePackager.contents(of: app)
        XCTAssertEqual(items.map(\.path), ["Demo.app", "Demo.app/Contents", "Demo.app/Contents/Info.plist", "Demo.app/Contents/MacOS",
                                           "Demo.app/Contents/MacOS/Demo", "Demo.app/Contents/Resources", "Demo.app/Contents/Resources/Empty",
                                           "Demo.app/Contents/Resources/empty.txt"])
        XCTAssertEqual(items.map(\.mode), [0o755, 0o755, 0o644, 0o755, 0o755, 0o755, 0o755, 0o644])
        let file = try UpdatePackager.archive(items, of: app), parsed = try UpdatePackager.readBack(file, root: "Demo.app")
        XCTAssertEqual(parsed.entries.map { UpdatePackager.Item(path: $0.path, content: $0.content, mode: $0.mode) }, items)
        XCTAssertEqual(try UpdatePackager.archive(items, of: app).sha256, file.sha256, "The same app must give the same archive")
        XCTAssertThrowsError(try UpdatePackager.readBack(.copy(of: file.data(maximum: file.size) + Data([1])), root: "Demo.app"))
        XCTAssertThrowsError(try UpdatePackager.readBack(file, root: "Other.app"))
        try add("Contents/MacOS/Demo", "Program", 0o700)
        XCTAssertThrowsError(try UpdatePackager.archive(items, of: app), "changed after it was examined")
    }

    func testFrameworkLinksSurvivePacking() throws {
        let versions = "Contents/Frameworks/Kit.framework/Versions"
        try FileManager.default.createDirectory(at: app.appendingPathComponent(versions + "/A"), withIntermediateDirectories: true)
        try add(versions + "/A/Kit", "code", 0o755)
        for (name, target) in [(versions + "/Current", "A"), ("Contents/Frameworks/Kit.framework/Kit", "Versions/Current/Kit")] {
            try FileManager.default.createSymbolicLink(atPath: app.appendingPathComponent(name).path, withDestinationPath: target)
        }
        let items = try UpdatePackager.contents(of: app), parsed = try UpdatePackager.readBack(UpdatePackager.archive(items, of: app), root: "Demo.app")
        XCTAssertEqual(items.filter { if case .link = $0.content { return true } else { return false } }.map(\.path),
                       ["Demo.app/Contents/Frameworks/Kit.framework/Kit", "Demo.app/Contents/Frameworks/Kit.framework/Versions/Current"])
        XCTAssertEqual(parsed.entries.map { UpdatePackager.Item(path: $0.path, content: $0.content, mode: $0.mode) }, items)
        try FileManager.default.createSymbolicLink(atPath: app.appendingPathComponent("Contents/Frameworks/Kit.framework/Up").path, withDestinationPath: "../..")
        XCTAssertThrowsError(try UpdatePackager.contents(of: app))
    }

    func testAnAppTheEngineRefusesWritesNothing() throws {
        let output = folder.appendingPathComponent("out")
        try FileManager.default.createDirectory(at: output, withIntermediateDirectories: false)
        func assertRefused(line: UInt = #line) {
            XCTAssertThrowsError(try UpdatePackager.pack(app: app, into: output), line: line) {
                guard case PackagingError.doctorFoundProblems(let report) = $0 else { return XCTFail("\($0)", line: line) }
                XCTAssertTrue(report.hasFailure, line: line)
            }
            XCTAssertEqual(try? FileManager.default.contentsOfDirectory(atPath: output.path), [], line: line)
        }
        let info = ["CFBundleIdentifier": "test.example.app", "CFBundleExecutable": "Demo"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        assertRefused()
        try FileManager.default.createSymbolicLink(atPath: app.appendingPathComponent("Contents/Resources/link").path, withDestinationPath: "/etc/hosts")
        XCTAssertThrowsError(try UpdatePackager.contents(of: app))
        assertRefused()
    }

    func testAnExistingFileOrLinkIsNeverReplaced() throws {
        let file = folder.appendingPathComponent("Demo-1.0.0.aar"), link = folder.appendingPathComponent("Demo-1.0.1.aar")
        try UpdatePackager.write(Data("first".utf8), to: file)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        for target in [file, link] {
            XCTAssertThrowsError(try UpdatePackager.write(Data("second".utf8), to: target)) {
                XCTAssertEqual($0 as? PackagingError, .outputExists(target.lastPathComponent))
            }
        }
        XCTAssertEqual(try Data(contentsOf: file), Data("first".utf8))
    }

    /// Opt-in: the path of a signed app that is known to update with Verqod.
    func testActualSignedAppIsPacked() throws {
        guard let path = ProcessInfo.processInfo.environment["VERQOD_TEST_DOCTOR_APP"] else { throw XCTSkip("No signed app configured") }
        let update = try UpdatePackager.pack(app: URL(fileURLWithPath: path), into: folder, ownLoader: true)
        let bytes = try Data(contentsOf: folder.appendingPathComponent(update.file))
        XCTAssertEqual(update.size, UInt64(bytes.count))
        XCTAssertEqual(update.sha256, sha256Hex(bytes))
        XCTAssertTrue(update.url.hasSuffix("/v\(update.version)/\(update.file)"))
        XCTAssertThrowsError(try UpdatePackager.pack(app: URL(fileURLWithPath: path), into: folder, ownLoader: true))
    }
}
