import XCTest
import AppKit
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

    /// Builds and launches a real throwaway app whose `main` is `body`.
    @MainActor
    private func launchApp(main body:String,plist extra:String="",_ check:(LaunchServicesCandidate) async throws->Void) async throws {
        let directory=FileManager.default.temporaryDirectory.appendingPathComponent("ls-crash-"+UUID().uuidString).resolvingSymlinksInPath()
        defer{try? FileManager.default.removeItem(at:directory)}
        let app=directory.appendingPathComponent("Crash.app"),macos=app.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at:macos,withIntermediateDirectories:true)
        let id="dev.verqod.tests.crash"+UUID().uuidString.lowercased().filter{$0 != "-"}
        try Data("""
        <?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>\(id)</string>\
        <key>CFBundleExecutable</key><string>Crash</string><key>CFBundlePackageType</key><string>APPL</string>\(extra)</dict></plist>
        """.utf8).write(to:app.appendingPathComponent("Contents/Info.plist"))
        let source=directory.appendingPathComponent("main.c")
        try Data("#include <unistd.h>\nint main(void){\(body)}\n".utf8).write(to:source)
        for command in [["/usr/bin/cc",source.path,"-o",macos.appendingPathComponent("Crash").path],["/usr/bin/codesign","-s","-",app.path]] {
            let process=Process()
            process.executableURL=URL(fileURLWithPath:command[0]);process.arguments=Array(command.dropFirst())
            process.standardError=FileHandle.nullDevice
            try process.run();process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus,0)
        }
        let policy=try ApplicationBundlePolicy(teamID:"ABCDE12345",bundleID:id,version:"1.0.0",build:1,executable:"Crash",entitlements:[:])
        try await check(LaunchServicesCandidate.launchFixture(at:app,bundle:.unverifiedFixture(policy:policy),transaction:UUID(),arguments:["--verqod-ready-socket","/nowhere"]))
    }

    /// The case that kept a broken version installed: LaunchServices answers
    /// with an app that has neither address nor identifier any more.
    @MainActor
    func testVersionThatEndsAtOnceCountsAsStopped() async throws {
        for pause in ["","usleep(300000);"] {
            try await launchApp(main:pause+"_exit(3);") { launched in
                XCTAssertThrowsError(try launched.exitWatch().check())
                let proof=await launched.stoppedProof(timeoutMilliseconds:5000)
                XCTAssertEqual(proof?.bundle,launched.bundle)
                XCTAssertEqual(proof?.isStillStopped(),true)
            }
        }
    }
    @MainActor
    func testVersionThatMacOSRefusesToStartCountsAsStopped() async throws {
        try await launchApp(main:"sleep(20);",plist:"<key>LSMinimumSystemVersion</key><string>99.0</string>") { launched in
            XCTAssertThrowsError(try launched.exitWatch().check())
            let tooShort=await launched.stoppedProof(timeoutMilliseconds:500)
            XCTAssertNil(tooShort,"without an instance the quiet must last")
            let proof=await launched.stoppedProof(timeoutMilliseconds:8000)
            XCTAssertNotNil(proof)
        }
    }
    /// LaunchServices keeps an ended app as "quitting" while the helper runs,
    /// because it counts the helper as part of the app. The kernel decides.
    @MainActor
    func testEndOfTheProcessCountsAlthoughLaunchServicesKeepsTheApp() async throws {
        let policy=try ApplicationBundlePolicy(teamID:"ABCDE12345",bundleID:"dev.verqod.tests.kept",version:"1.0.0",build:1,executable:"sleep",entitlements:[:])
        let process=Process()
        process.executableURL=URL(fileURLWithPath:"/bin/sleep");process.arguments=["60"]
        try process.run()
        defer{process.terminate()}
        // Any app that keeps running stands for one that LaunchServices keeps listing.
        guard let kept=NSWorkspace.shared.runningApplications.first(where:{$0.bundleIdentifier=="com.apple.finder" && !$0.isTerminated}) else{throw XCTSkip("No Finder")}
        let launched=LaunchServicesCandidate(fixture:kept,exit:ProcessExitWatch(pid:process.processIdentifier),
            bundle:.unverifiedFixture(policy:policy),program:URL(fileURLWithPath:"/usr/bin/true"))
        let early=await launched.waitUntilStopped(timeoutMilliseconds:300)
        XCTAssertFalse(early)
        process.terminate();process.waitUntilExit()
        let late=await launched.waitUntilStopped(timeoutMilliseconds:5000)
        XCTAssertTrue(late)
        XCTAssertFalse(kept.isTerminated)
        XCTAssertFalse(RegisteredInstanceQuiescence.hasEnded(kept),"its own process still runs")
    }

    /// A version that hands over to a second process of itself and ends.
    @MainActor
    func testVersionWithARunningSuccessorIsNeverStopped() async throws {
        try await launchApp(main:"if(fork()==0){setsid();sleep(8);}_exit(0);") { launched in
            let early=await launched.stoppedProof(timeoutMilliseconds:3000)
            XCTAssertNil(early)
            let late=await launched.stoppedProof(timeoutMilliseconds:20000)
            XCTAssertNotNil(late,"the successor has ended")
        }
    }
    @MainActor
    func testRunningProcessOfTheProgramIsNeverStopped() async throws {
        try await launchApp(main:"sleep(20);",plist:"<key>LSMinimumSystemVersion</key><string>99.0</string>") { launched in
            // LaunchServices knows nothing of it; only the kernel does.
            let program=launched.applicationURL.appendingPathComponent("Contents/MacOS/Crash"),process=Process()
            process.executableURL=program
            try process.run()
            defer{process.terminate()}
            XCTAssertEqual(ProgramProcesses.running(program),[process.processIdentifier])
            let proof=await launched.stoppedProof(timeoutMilliseconds:3000)
            XCTAssertNil(proof)
        }
        // A process that starts after the proof is seen right before replacing.
        try await launchApp(main:"sleep(20);",plist:"<key>LSMinimumSystemVersion</key><string>99.0</string>") { launched in
            let observed=await launched.stoppedProof(timeoutMilliseconds:8000),proof=try XCTUnwrap(observed),process=Process()
            process.executableURL=launched.applicationURL.appendingPathComponent("Contents/MacOS/Crash")
            try process.run()
            defer{process.terminate()}
            XCTAssertFalse(proof.isStillStopped())
        }
    }

    @MainActor
    func testFastSignedFixtureExitIsRecognizedAsStopped() async throws {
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
        // The app has often ended before LaunchServices answers; then it comes
        // back without an identity, which must still count as an ended launch.
        let launched=try await LaunchServicesCandidate.launchFixture(at:app,bundle:evidence.bundle,transaction:tx,arguments:["--health"])
        XCTAssertEqual(launched.transaction,tx)
        XCTAssertEqual(launched.bundle,evidence.bundle)
        let stopped=await launched.waitUntilStopped(timeoutMilliseconds:3000)
        XCTAssertTrue(stopped)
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
