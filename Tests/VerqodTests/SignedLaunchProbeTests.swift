import XCTest
import Foundation
@testable import Verqod

final class SignedLaunchProbeTests:XCTestCase {
    func testRealSignedChildIsVerifiedWhileSuspendedBeforeRunningHealthProbe() throws {
        let env=ProcessInfo.processInfo.environment
        guard let path=env["NATIVE_UPDATER_TEST_SIGNED_BUNDLE"],let team=env["NATIVE_UPDATER_TEST_TEAM"],
              let id=env["NATIVE_UPDATER_TEST_BUNDLE_ID"],let exec=env["NATIVE_UPDATER_TEST_EXECUTABLE"]
              else{throw XCTSkip("Approved signed dummy not configured")}
        let app=URL(fileURLWithPath:path)
        let policy=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.1.0",build:1,executable:exec,entitlements:[:])
        let expected=try NotarizedApplicationVerifier.verify(at:app,policy:policy)
        let result=try SignedLaunchProbe.runHealth(at:app,policy:policy,expectedCodeID:expected.bundle.codeID)
        XCTAssertEqual(result,"health:1\n")
        XCTAssertThrowsError(try SignedLaunchProbe.runHealth(at:app,policy:policy,expectedCodeID:String(repeating:"0",count:40)))
    }
}
