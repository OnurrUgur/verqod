import Foundation
import XCTest
@testable import Verqod

final class ApplicationBundleVerifierTests: XCTestCase {
    func testInvalidArtifactPolicyRejectsUnsafeIdentifierAndWeakenedRuntime() throws {
        XCTAssertThrowsError(try ApplicationBundlePolicy(teamID: "ABCDEFGHIJ", bundleID: "bad\" or true",
            version:"1.0.0",build:1,executable:"App",entitlements:[:]))
        XCTAssertThrowsError(try ApplicationBundlePolicy(teamID: "ABCDEFGHIJ", bundleID:"test.example.app",
            version:"1.0.0",build:1,executable:"../App",entitlements:[:]))
        XCTAssertThrowsError(try ApplicationBundlePolicy(teamID: "ABCDEFGHIJ", bundleID:"test.example.app",
            version:"1.0.0",build:1,executable:"App",entitlements:["com.apple.security.cs.disable-library-validation":.flag(true)]))
        XCTAssertThrowsError(try ApplicationBundlePolicy(teamID: "ABCDEFGHIJ", bundleID:"test.example.app",
            version:"1.0.0",build:0,executable:"App",entitlements:[:]))
    }

    func testActualNotarizedOptInFixtureExactIdentityAndTamperRejection() throws {
        let e = ProcessInfo.processInfo.environment
        guard let path = e["NATIVE_UPDATER_TEST_SIGNED_BUNDLE"],let team=e["NATIVE_UPDATER_TEST_TEAM"],
              let id=e["NATIVE_UPDATER_TEST_BUNDLE_ID"],let version=e["NATIVE_UPDATER_TEST_VERSION"],
              let b=e["NATIVE_UPDATER_TEST_BUILD"],let build=UInt64(b),let executable=e["NATIVE_UPDATER_TEST_EXECUTABLE"] else {
            throw XCTSkip("External authorized notarized synthetic fixture not configured")
        }
        let source = URL(fileURLWithPath:path)
        let p = try ApplicationBundlePolicy(teamID:team,bundleID:id,version:version,build:build,executable:executable,entitlements:[:])
        let proof = try ApplicationBundleVerifier.verify(at:source,policy:p)
        let assessed = try NotarizedApplicationVerifier.verify(at:source,policy:p)
        XCTAssertEqual(assessed.bundle,proof)
        XCTAssertEqual(proof.build,build)
        XCTAssertEqual(proof.codeID.count,40)
        let wrong = try ApplicationBundlePolicy(teamID:team,bundleID:id,version:version,build:build+1,executable:executable,entitlements:[:])
        XCTAssertThrowsError(try ApplicationBundleVerifier.verify(at:source,policy:wrong))
        let wrongGroup = try ApplicationBundlePolicy(teamID:team,bundleID:id,version:version,build:build,executable:executable,
                                                    entitlements:["keychain-access-groups":.texts(["test.example.group"])])
        XCTAssertThrowsError(try ApplicationBundleVerifier.verify(at:source,policy:wrongGroup))
        let fm = FileManager.default, temp = fm.temporaryDirectory.appendingPathComponent("bundle-verifier-" + UUID().uuidString)
        try fm.createDirectory(at:temp,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer { try? fm.removeItem(at:temp) }
        let copy = temp.appendingPathComponent("Fixture.app")
        try fm.copyItem(at:source,to:copy)
        try Data("modified test resource".utf8).write(to:copy.appendingPathComponent("Contents/Resources/version.txt"))
        XCTAssertThrowsError(try ApplicationBundleVerifier.verify(at:copy,policy:p))
        XCTAssertThrowsError(try NotarizedApplicationVerifier.verify(at:copy,policy:p))
    }
}
