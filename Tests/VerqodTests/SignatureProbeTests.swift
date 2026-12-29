import XCTest
import Foundation
import Darwin
@testable import Verqod

final class SignatureProbeTests: XCTestCase {
    private let identifier = "test.example.fixture"
    /// This fixture uses ad hoc signing only, without credentials, on a fresh copy of a harmless system executable.
    private func withFixture<T>(build: Int = 1, nested: Bool = false, _ body: (URL) throws -> T) throws -> T {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("signature-synthetic-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let app = root.appendingPathComponent("Fixture.app", isDirectory: true)
        let contents = app.appendingPathComponent("Contents", isDirectory: true)
        let macos = contents.appendingPathComponent("MacOS", isDirectory: true)
        let resources = contents.appendingPathComponent("Resources", isDirectory: true)
        try fm.createDirectory(at: macos, withIntermediateDirectories: true)
        try fm.createDirectory(at: resources, withIntermediateDirectories: true)
        let executable = macos.appendingPathComponent("Fixture")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: executable)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
        let info: [String: Any] = ["CFBundleIdentifier": identifier, "CFBundleExecutable": "Fixture", "CFBundlePackageType": "APPL", "CFBundleVersion": String(build), "CFBundleShortVersionString": "0.\(build).0"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
        try Data("synthetic resource".utf8).write(to: resources.appendingPathComponent("fixture.txt"))
        func sign(_ url: URL, id: String) throws {
            let signing = Process(); signing.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            signing.arguments = ["--force", "--sign", "-", "--identifier", id, url.path]
            signing.standardOutput = FileHandle.nullDevice; signing.standardError = FileHandle.nullDevice
            try signing.run(); signing.waitUntilExit(); XCTAssertEqual(signing.terminationStatus, 0)
            guard signing.terminationStatus == 0 else { throw UpdateError.invalidConfiguration }
        }
        if nested {
            let helpers = contents.appendingPathComponent("Helpers", isDirectory: true)
            try fm.createDirectory(at: helpers, withIntermediateDirectories: false)
            let helper = helpers.appendingPathComponent("FixtureHelper")
            try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: helper)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helper.path)
            try sign(helper, id: identifier + ".helper")
        }
        try sign(app, id: identifier)
        return try body(app)
    }
    func testSDKStrictIntegrityCanCheckSyntheticAdHocBundle() throws {
        try withFixture { app in
            XCTAssertTrue(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: "identifier \"\(identifier)\""))
            XCTAssertFalse(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: "identifier \"wrong.identifier\""))
        }
    }
    func testResourceTamperingFailsStrictIntegrity() throws {
        try withFixture { app in
            try Data("modified".utf8).write(to: app.appendingPathComponent("Contents/Resources/fixture.txt"))
            XCTAssertFalse(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: "identifier \"\(identifier)\""))
        }
    }
    func testAdHocSignatureCannotPassOfficialDeveloperIDRequirement() throws {
        try withFixture { app in
            let identity = try OfficialIdentity(teamID: "ABCDEFGHIJ", bundleID: identifier)
            XCTAssertTrue(BundleSignatureProbe.compilesRequirement(identity.requirement))
            XCTAssertFalse(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: identity.requirement))
        }
    }
    func testUnsafeIdentityCannotInjectRequirement() throws {
        XCTAssertThrowsError(try OfficialIdentity(teamID: "1234\" or true", bundleID: identifier))
        XCTAssertThrowsError(try OfficialIdentity(teamID: "ABCDEFGHIJ", bundleID: "bad\" or true"))
    }
    func testSameVolumeExchangeAndRollbackOfIntactSignedFixtureBundles() throws {
        try withFixture(build: 1) { old in
            try withFixture(build: 2) { staged in
                let requirement = "identifier \"\(identifier)\""
                func build(_ app: URL) throws -> String? {
                    guard BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: requirement) else { throw UpdateError.invalidManifest }
                    let data = try Data(contentsOf: app.appendingPathComponent("Contents/Info.plist"))
                    return (try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])?["CFBundleVersion"] as? String
                }
                func swap() throws {
                    let rc = old.path.withCString { a in staged.path.withCString { b in renamex_np(a, b, UInt32(RENAME_SWAP)) } }
                    guard rc == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                }
                XCTAssertEqual(try build(old), "1")
                XCTAssertEqual(try build(staged), "2")
                try swap()
                XCTAssertEqual(try build(old), "2")
                XCTAssertEqual(try build(staged), "1")
                // Simulate a failed post-swap health result; restore the retained old fixture.
                try swap()
                XCTAssertEqual(try build(old), "1")
                XCTAssertEqual(try build(staged), "2")
            }
        }
    }

    func testNestedCodeModificationRejected() throws {
        try withFixture(nested: true) { app in
            let req = "identifier \"\(identifier)\""
            XCTAssertTrue(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: req))
            let helper = app.appendingPathComponent("Contents/Helpers/FixtureHelper")
            let handle = try FileHandle(forWritingTo: helper)
            try handle.seek(toOffset: 4096); try handle.write(contentsOf: Data([0xFF, 0xAA, 0xBB, 0xCC])); try handle.close()
            XCTAssertFalse(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: req))
        }
    }
    func testRootSymlinkRejectedEvenWhenTargetValid() throws {
        try withFixture { app in
            let link = app.deletingLastPathComponent().appendingPathComponent("Link.app")
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: app)
            XCTAssertFalse(BundleSignatureProbe.checkStrictIntegrity(at: link, requirement: "identifier \"\(identifier)\""))
        }
    }
    func testModifiedInfoPlistRejected() throws {
        try withFixture { app in
            let plist = app.appendingPathComponent("Contents/Info.plist")
            let raw = try Data(contentsOf: plist)
            var value = try XCTUnwrap(PropertyListSerialization.propertyList(from: raw, format: nil) as? [String: Any])
            value["CFBundleVersion"] = "999"
            try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0).write(to: plist)
            XCTAssertFalse(BundleSignatureProbe.checkStrictIntegrity(at: app, requirement: "identifier \"\(identifier)\""))
        }
    }
}
