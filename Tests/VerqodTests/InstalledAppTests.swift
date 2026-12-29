import Security
import XCTest
@testable import Verqod

/// Opt-in: packs, unpacks and verifies a copy of a real Developer ID app.
/// `VERQOD_TEST_INSTALLED_APP` is its path. The app itself is only read.
final class InstalledAppTests: XCTestCase {
    func testARealAppSurvivesTheArchiveWithItsSignature() throws {
        guard let path = ProcessInfo.processInfo.environment["VERQOD_TEST_INSTALLED_APP"] else { throw XCTSkip("No installed app configured") }
        let app = URL(fileURLWithPath: path)
        var code: SecStaticCode?, info: CFDictionary?
        XCTAssertEqual(SecStaticCodeCreateWithPath(app as CFURL, [], &code), errSecSuccess)
        XCTAssertEqual(SecCodeCopySigningInformation(try XCTUnwrap(code), SecCSFlags(rawValue: kSecCSSigningInformation), &info), errSecSuccess)
        let values = try XCTUnwrap(info as? [String: Any]), plist = try XCTUnwrap(values[kSecCodeInfoPList as String] as? [String: Any])
        func text(_ key: String) throws -> String { try XCTUnwrap(plist[key] as? String) }
        let rights = try XCTUnwrap(IntegrationDiagnostics.entitlements(values[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]))
        let policy = try ApplicationBundlePolicy(teamID: XCTUnwrap(values[kSecCodeInfoTeamIdentifier as String] as? String), bundleID: text("CFBundleIdentifier"),
                                                 version: text("CFBundleShortVersionString"), build: XCTUnwrap(UInt64(text("CFBundleVersion"))),
                                                 executable: text("CFBundleExecutable"), entitlements: rights)
        func timed<Result>(_ name: String, _ work: () throws -> Result) throws -> Result {
            let start = Date(); defer { print(String(format: "%@: %.1f s", name, Date().timeIntervalSince(start))) }
            return try work()
        }
        let original = try timed("verify original") { try ApplicationBundleVerifier.verify(at: app, policy: policy) }
        let items = try timed("list") { try UpdatePackager.contents(of: app) }
        let file = try timed("archive") { try UpdatePackager.archive(items, of: app) }
        let parsed = try timed("read back") { try UpdatePackager.readBack(file, root: app.lastPathComponent) }
        let stage = try timed("stage") { try FixtureStage.create(from: parsed) }
        defer { try? FileManager.default.removeItem(at: stage.root) }
        let copy = try timed("verify copy") { try ApplicationBundleVerifier.verify(at: stage.verifiedAppURL(), policy: policy) }
        XCTAssertEqual(copy.sliceCodeIDs, original.sliceCodeIDs)
        print("\(items.count) items, \(file.size >> 20) MiB, \(copy.sliceCodeIDs.keys.map(\.rawValue).sorted()), "
              + "\(items.filter { if case .link = $0.content { return true } else { return false } }.count) links")
        var usage = rusage()
        getrusage(RUSAGE_SELF, &usage)
        print("most memory used: \(usage.ru_maxrss >> 20) MiB")
    }
}
