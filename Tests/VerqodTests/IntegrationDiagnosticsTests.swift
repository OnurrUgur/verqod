import XCTest
@testable import Verqod

/// Synthetic apps only. An ad-hoc signature has no team, so nothing here can pass the engine.
final class IntegrationDiagnosticsTests: XCTestCase {
    private var folder: URL!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("doctor-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

    private func configuration(_ changes: [String: Any?] = [:]) -> [String: Any] {
        var values: [String: Any] = [
            "TeamID": "ABCDEFGHIJ", "HostBundleIdentifier": "test.example.app", "HostExecutable": "Demo", "HostVersion": "1.2.3",
            "HelperIdentifier": "test.example.helper", "HostBuild": 7, "MinimumEpoch": 1, "MinimumSequence": 1, "MinimumLaunchableBuild": 7,
            "RootPublicKey": Data(repeating: 9, count: 32).base64EncodedString(), "ReleaseBase": "https://archives.example/releases/",
            "AssetPrefix": "Demo-", "MetadataOrigin": "https://metadata.example", "AuthorizationURL": "https://metadata.example/authorization.json",
            "ManifestURL": "https://metadata.example/manifest.json", "AssetRedirectHosts": [String](), "HostEntitlements": [String: Any]()]
        for (key, value) in changes { values[key] = value }
        return values
    }

    @discardableResult
    private func makeApp(version: String = "1.2.3", build: String = "7", configuration: [String: Any]?, program: [UInt8]? = nil) throws -> URL {
        let app = folder.appendingPathComponent("Demo.app"), programs = app.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: programs, withIntermediateDirectories: true)
        var plist: [String: Any] = ["CFBundleIdentifier": "test.example.app", "CFBundleExecutable": "Demo", "CFBundlePackageType": "APPL",
                                    "CFBundleShortVersionString": version, "CFBundleVersion": build]
        plist["VerqodConfiguration"] = configuration
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        let native: [UInt8] = Processor.running == .arm64 ? [0x0c, 0, 0, 1] : [0x07, 0, 0, 1]
        try Data(program ?? [0xcf, 0xfa, 0xed, 0xfe] + native + [0, 0, 0, 0, 2] + [UInt8](repeating: 0, count: 19)).write(to: programs.appendingPathComponent("Demo"))
        return app
    }
    private func status(_ id: String, _ app: URL) -> DiagnosticFinding.Status? {
        IntegrationDiagnostics.inspect(app: app).findings.first { $0.id == id }?.status
    }

    func testNotAnAppIsOneClearFailure() {
        let report = IntegrationDiagnostics.inspect(app: folder)
        XCTAssertEqual(report.findings.map(\.id), ["app.bundle"])
        XCTAssertTrue(report.hasFailure)
    }

    func testUnsignedAppNeverPassesEvenWhenItsConfigurationIsRight() throws {
        let app = try makeApp(configuration: configuration())
        for id in ["app.version", "app.executable", "app.architecture", "app.contents", "app.size", "config.present", "config.matches",
                   "config.root_key", "config.floors", "config.addresses"] {
            XCTAssertEqual(status(id, app), .pass, id)
        }
        for id in ["app.signature", "helper.present", "engine"] { XCTAssertEqual(status(id, app), .fail, id) }
        for id in ["app.notarization", "feed.live", "app.health"] { XCTAssertEqual(status(id, app), .notChecked, id) }
    }

    func testVersionsTheEngineCannotCompareAreReported() throws {
        for (version, build) in [("1.2", "7"), ("1.2.3-beta", "7"), ("1.2.3", "7.1"), ("1.2.3", "0"), ("1.2.3", "007")] {
            XCTAssertEqual(status("app.version", try makeApp(version: version, build: build, configuration: nil)), .fail, "\(version) \(build)")
        }
    }

    func testContentsTheArchiveReaderRefusesAreReported() throws {
        let app = try makeApp(configuration: nil), resources = app.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: false)
        for name in ["icon@2x.png", "a+b.txt", "Türkçe.txt"] { try Data().write(to: resources.appendingPathComponent(name)) }
        XCTAssertEqual(status("app.contents", app), .pass)
        for name in ["a%b.txt", "a:b.txt", "hidden\u{200B}.txt"] {
            let file = resources.appendingPathComponent(name)
            try Data().write(to: file)
            XCTAssertEqual(status("app.contents", app), .fail, name)
            try FileManager.default.removeItem(at: file)
        }
        let link = resources.appendingPathComponent("Current")
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: "A")
        XCTAssertEqual(status("app.contents", app), .fail)
        try FileManager.default.removeItem(at: link)
        try Data().write(to: app.appendingPathComponent("Contents/MacOS/tool"))
        XCTAssertEqual(status("app.executable", app), .fail)
        let programs = app.appendingPathComponent("Contents/MacOS")
        try Data(contentsOf: programs.appendingPathComponent("Demo")).write(to: programs.appendingPathComponent("tool"))
        XCTAssertEqual(status("app.executable", app), .pass, "a second real program")
        try FileManager.default.removeItem(at: programs.appendingPathComponent("Demo"))
        XCTAssertEqual(status("app.executable", app), .fail, "no main program")
    }

    func testUnusualPermissionsAreAWarning() throws {
        let app = try makeApp(configuration: nil)
        XCTAssertNil(status("app.modes", app))
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: app.appendingPathComponent("Contents/Info.plist").path)
        XCTAssertEqual(status("app.modes", app), .warning)
    }

    func testTooManyFilesAreReported() throws {
        let app = try makeApp(configuration: nil), resources = app.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: false)
        for index in 0..<ArchiveLimits.production.maximumEntries { try Data().write(to: resources.appendingPathComponent("\(index).txt")) }
        XCTAssertEqual(status("app.size", app), .fail)
    }

    func testDamagedAndForeignProgramsAreNotCalledSupported() throws {
        XCTAssertEqual(status("app.architecture", try makeApp(configuration: nil, program: [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2])), .fail)
        XCTAssertEqual(status("app.architecture", try makeApp(configuration: nil, program: Array("#!/bin/sh".utf8))), .fail)
        let other: [UInt8] = Processor.running == .arm64 ? [0x07, 0, 0, 1] : [0x0c, 0, 0, 1]
        XCTAssertEqual(status("app.architecture", try makeApp(configuration: nil, program: [0xcf, 0xfa, 0xed, 0xfe] + other + [0, 0, 0, 0, 2] + [UInt8](repeating: 0, count: 19))), .warning)
    }

    func testMissingAndWronglyTypedKeysAreNamed() throws {
        func missing(_ changes: [String: Any?]) throws -> [String] {
            let data = try PropertyListSerialization.data(fromPropertyList: configuration(changes), format: .xml, options: 0)
            return IntegrationDiagnostics.missingKeys(try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]))
        }
        XCTAssertEqual(try missing([:]), [])
        XCTAssertEqual(try missing(["TeamID": nil, "HostBuild": "7", "AssetRedirectHosts": "x"]), ["TeamID", "HostBuild", "AssetRedirectHosts"])
    }

    func testConfigurationMistakesAreReported() throws {
        let cases: [(String, [String: Any?])] = [
            ("config.matches", ["HostVersion": "1.2.4"]), ("config.matches", ["HostBuild": 8]),
            ("config.root_key", ["RootPublicKey": "bm90IGEga2V5"]), ("config.floors", ["MinimumLaunchableBuild": 8]),
            ("config.addresses", ["ReleaseBase": "https://metadata.example/releases/"]),
            ("config.addresses", ["ManifestURL": "http://metadata.example/manifest.json"]),
            ("config.addresses", ["ManifestURL": "https://other.example/manifest.json"]),
            ("config.addresses", ["MetadataOrigin": "https://metadata.example/"]),
            ("config.addresses", ["ManifestURL": "https://metadata.example/authorization.json"])]
        for (id, change) in cases {
            XCTAssertEqual(status(id, try makeApp(configuration: configuration(change))), .fail, "\(id) \(change)")
        }
    }

    func testAConfigurationTheLoaderRefusesIsAFailure() throws {
        func app(_ manual: String?, helper: String = "VerqodHelper.app") throws -> URL {
            let app = try makeApp(configuration: configuration(["ManualDownloadURL": manual]))
            try? FileManager.default.removeItem(at: app.appendingPathComponent("Contents/Helpers"))
            let nested = app.appendingPathComponent("Contents/Helpers/\(helper)/Contents")
            try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
            try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "test.example.helper"], format: .xml, options: 0).write(to: nested.appendingPathComponent("Info.plist"))
            return app
        }
        XCTAssertEqual(status("loader", try app("https://example.com/")), .pass)
        XCTAssertEqual(status("loader", try app(nil)), .fail)
        XCTAssertEqual(status("loader", try app("http://example.com/")), .fail)
        XCTAssertEqual(status("loader", try app("https://example.com/", helper: "Other.app")), .fail)
        let own = IntegrationDiagnostics.inspect(app: try app(nil), ownLoader: true)
        XCTAssertEqual(own.findings.first { $0.id == "loader" }?.status, .notChecked)
    }

    func testInspectionChangesNothing() throws {
        let app = try makeApp(configuration: configuration())
        func snapshot() throws -> [String: Date?] {
            var result: [String: Date?] = [:]
            for path in try FileManager.default.subpathsOfDirectory(atPath: app.path) {
                result[path] = try FileManager.default.attributesOfItem(atPath: app.appendingPathComponent(path).path)[.modificationDate] as? Date
            }
            return result
        }
        let before = try snapshot()
        _ = IntegrationDiagnostics.inspect(app: app)
        XCTAssertEqual(before, try snapshot())
    }

    /// Opt-in: the path of a signed app that is known to update with Verqod.
    func testActualSignedAppPassesTheEngine() throws {
        guard let path = ProcessInfo.processInfo.environment["VERQOD_TEST_DOCTOR_APP"] else { throw XCTSkip("No signed app configured") }
        // The known app is Keynod's test build, which has its own loader.
        let report = IntegrationDiagnostics.inspect(app: URL(fileURLWithPath: path), ownLoader: true)
        XCTAssertFalse(report.hasFailure, "\(report.findings.filter { $0.status == .fail })")
        XCTAssertEqual(report.findings.first { $0.id == "engine" }?.status, .pass)
        let copy = folder.appendingPathComponent(URL(fileURLWithPath: path).lastPathComponent)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: path), to: copy)
        try Data("changed".utf8).write(to: copy.appendingPathComponent("Contents/Resources/added.txt"))
        XCTAssertEqual(status("app.signature", copy), .fail)
        XCTAssertEqual(status("engine", copy), .fail)
    }
}
