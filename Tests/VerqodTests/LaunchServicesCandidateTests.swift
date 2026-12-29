import XCTest
import Foundation
import Darwin
@testable import Verqod

final class LaunchServicesCandidateTests:XCTestCase {
    func testRegisteredInstanceQuiescenceToleratesShortLagButNotPersistentActivity() {
        var observations=0
        XCTAssertTrue(RegisteredInstanceQuiescence.wait(timeoutMilliseconds:300){
            observations+=1
            return observations>=3
        })
        XCTAssertGreaterThanOrEqual(observations,3)
        XCTAssertFalse(RegisteredInstanceQuiescence.wait(timeoutMilliseconds:100){false})
    }

    @MainActor
    func testFastFixtureExitWithoutIdentityIsNeverAssumedSafe() async throws {
        let env=ProcessInfo.processInfo.environment
        guard env["NATIVE_UPDATER_TEST_LAUNCHSERVICES"]=="1",
              let original=env["NATIVE_UPDATER_TEST_SIGNED_BUNDLE"],let team=env["NATIVE_UPDATER_TEST_TEAM"],
              let id=env["NATIVE_UPDATER_TEST_BUNDLE_ID"],let exe=env["NATIVE_UPDATER_TEST_EXECUTABLE"]
            else{throw XCTSkip("Opt-in approved signed dummy app required")}
        let directory=FileManager.default.temporaryDirectory.appendingPathComponent("ls-candidate-"+UUID().uuidString).resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:directory)}
        let app=directory.appendingPathComponent("Fixture.app")
        let copy=Process();copy.executableURL=URL(fileURLWithPath:"/usr/bin/ditto");copy.arguments=[original,app.path]
        try copy.run();copy.waitUntilExit();XCTAssertEqual(copy.terminationStatus,0)
        let policy=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.1.0",build:1,executable:exe,entitlements:[:])
        let evidence=try NotarizedApplicationVerifier.verify(at:app,policy:policy)
        let tx=UUID()
        do {
            let launched=try await LaunchServicesCandidate.launchFixture(at:app,bundle:evidence.bundle,transaction:tx,arguments:["--health"])
            XCTAssertEqual(launched.transaction,tx)
            XCTAssertEqual(launched.bundle,evidence.bundle)
            let stopped=await launched.waitUntilStopped(timeoutMilliseconds:3000)
            XCTAssertTrue(stopped)
        } catch let error as UpdateError {
            // A very short-lived app can disappear before LaunchServices
            // delivers its instance metadata. Missing identity is UNKNOWN,
            // not proof that the exact candidate stopped or may be restored.
            XCTAssertEqual(error,.invalidSignature)
        }
    }

    @MainActor
    func testLongLivedSignedPeerFixtureTracksExactLaunchAndExit() async throws {
        let env=ProcessInfo.processInfo.environment
        guard env["NATIVE_UPDATER_TEST_LAUNCHSERVICES"]=="1",
              let path=env["NATIVE_UPDATER_TEST_LIVE_LS_BUNDLE"],
              let team=env["NATIVE_UPDATER_TEST_TEAM"],let id=env["NATIVE_UPDATER_TEST_BUNDLE_ID"]
            else{throw XCTSkip("Opt-in long-lived signed synthetic peer fixture")}
        // Never depend on an existing fixture app's registration or mutate
        // its source bundle. Use a new private copy for each test.
        let directory=FileManager.default.temporaryDirectory.appendingPathComponent("ls-live-candidate-"+UUID().uuidString).resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:directory)}
        let app=directory.appendingPathComponent("Fixture.app")
        let copy=Process();copy.executableURL=URL(fileURLWithPath:"/usr/bin/ditto");copy.arguments=[path,app.path]
        try copy.run();copy.waitUntilExit();XCTAssertEqual(copy.terminationStatus,0)
        // This local signed fixture exercises process identity only; no
        // production notarization or installation assertion.
        let policy=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.2.0",build:2,executable:"FixtureHost",entitlements:[:])
        let verified=try ApplicationBundleVerifier.verify(at:app,policy:policy)
        let tx=UUID()
        let listener=try LocalUpdateSocket.Listener()
        let launched=try await LaunchServicesCandidate.launchFixture(at:app,bundle:verified,transaction:tx,
            arguments:["--verqod-ready-socket",listener.path])
        XCTAssertEqual(launched.transaction,tx)
        XCTAssertEqual(launched.bundle,verified)
        let fd=try listener.accept(timeoutMilliseconds:3000)
        // Harmless AppKit fixture entered its real applicationDidFinishLaunching
        // callback and is waiting for the helper before closing.
        let challenge=Data(repeating:0x4A,count:80)
        XCTAssertEqual(challenge.withUnsafeBytes{Darwin.write(fd,$0.baseAddress,80)},80)
        var echoed=Data(count:80)
        var offset=0
        try echoed.withUnsafeMutableBytes{buffer in
            while offset<buffer.count {
                var p=pollfd(fd:fd,events:Int16(POLLIN),revents:0)
                guard poll(&p,1,1000)==1 else{throw UpdateError.invalidTransition}
                let n=Darwin.read(fd,buffer.baseAddress!.advanced(by:offset),buffer.count-offset)
                guard n>0 else{throw UpdateError.invalidTransition};offset+=n
            }
        }
        XCTAssertEqual(echoed,challenge)
        close(fd)
        let observed=await launched.stoppedProof(timeoutMilliseconds:5000)
        let stopped=try XCTUnwrap(observed)
        XCTAssertEqual(stopped.transaction,tx)
        XCTAssertEqual(stopped.bundle,verified)
        XCTAssertEqual(stopped.applicationURL.path,app.path)
    }
}
