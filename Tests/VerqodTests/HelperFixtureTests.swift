import Foundation
import XCTest
@testable import Verqod

final class HelperFixtureTests: XCTestCase {
    private let sourceDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures/Phase2Helper", isDirectory: true)
    private func compile(_ source: String, to binary: URL, defines: [String] = []) throws {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        p.arguments = ["-Wall", "-Wextra", "-Werror", "-O2"] + defines + [sourceDirectory.appendingPathComponent(source).path, "-o", binary.path]
        p.standardOutput = FileHandle.nullDevice
        let err = Pipe(); p.standardError = err
        try p.run(); p.waitUntilExit()
        XCTAssertEqual(p.terminationStatus, 0, String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
        guard p.terminationStatus == 0 else { throw FixtureArchiveError.io }
    }
    private func withFixture<T>(candidateFails: Bool = false, symlinkCandidate: Bool = false, candidateSlow: Bool = false, faultStage: Int = 0, _ body: (URL) throws -> T) throws -> T {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("native-updater-helper-fixture-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]); defer { try? fm.removeItem(at: root) }
        try Data("NATIVE_UPDATER_FIXTURE_ONLY_V1\n".utf8).write(to: root.appendingPathComponent(".fixture-marker"), options: .withoutOverwriting)
        let old = root.appendingPathComponent("installed.fixture"), new = root.appendingPathComponent(symlinkCandidate ? "other.fixture" : "staged.fixture")
        try fm.createDirectory(at: old, withIntermediateDirectories: false); try fm.createDirectory(at: new, withIntermediateDirectories: false)
        try compile("host.c", to: old.appendingPathComponent("FixtureHost"), defines: ["-DVERSION=1"])
        try compile("host.c", to: new.appendingPathComponent("FixtureHost"), defines: ["-DVERSION=2", "-DFAIL_HEALTH=\(candidateFails ? 1 : 0)", "-DSLOW_HEALTH=\(candidateSlow ? 1 : 0)"])
        try Data("1".utf8).write(to: old.appendingPathComponent("version")); try Data("2".utf8).write(to: new.appendingPathComponent("version"))
        if symlinkCandidate { try fm.createSymbolicLink(at: root.appendingPathComponent("staged.fixture"), withDestinationURL: new) }
        try compile("helper.c", to: root.appendingPathComponent("FixtureHelper"), defines: ["-DFAULT_STAGE=\(faultStage)"])
        return try body(root)
    }
    private func version(_ root: URL) throws -> String { try String(contentsOf: root.appendingPathComponent("installed.fixture/version"), encoding: .utf8) }
    private func runHelper(_ root: URL, action: UInt8?) throws -> (Int32, String) {
        let p = Process(), input = Pipe(), output = Pipe()
        p.executableURL = root.appendingPathComponent("FixtureHelper"); p.currentDirectoryURL = root; p.standardInput = input; p.standardOutput = output
        p.standardError = FileHandle.nullDevice
        try p.run()
        if let action { try input.fileHandleForWriting.write(contentsOf: Data([action])) }
        try input.fileHandleForWriting.close(); p.waitUntilExit()
        return (p.terminationStatus, String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }
    func testHelperWaitsForFixtureExitThenSwapsAndLaunchesCandidate() throws {
        try withFixture { root in
            let host = Process(), hostInput = Pipe(), helper = Process(), helperInput = Pipe(), helperOutput = Pipe()
            host.executableURL = root.appendingPathComponent("installed.fixture/FixtureHost"); host.arguments = ["--wait"]
            host.standardInput = hostInput; host.standardOutput = FileHandle.nullDevice
            try host.run()
            defer { if host.isRunning { try? hostInput.fileHandleForWriting.close(); host.waitUntilExit() } }
            helper.executableURL = root.appendingPathComponent("FixtureHelper"); helper.currentDirectoryURL = root
            helper.standardInput = helperInput; helper.standardOutput = helperOutput; helper.standardError = FileHandle.nullDevice
            try helper.run()
            defer { if helper.isRunning { try? helperInput.fileHandleForWriting.close(); helper.waitUntilExit() } }
            Thread.sleep(forTimeInterval: 0.05)
            XCTAssertTrue(host.isRunning); XCTAssertTrue(helper.isRunning); XCTAssertEqual(try version(root), "1")
            // Trusted test harness witnesses actual dummy host exit before delivering consent/exit signal.
            try hostInput.fileHandleForWriting.write(contentsOf: Data([113])); try hostInput.fileHandleForWriting.close(); host.waitUntilExit()
            XCTAssertEqual(host.terminationStatus, 0)
            try helperInput.fileHandleForWriting.write(contentsOf: Data([71])); try helperInput.fileHandleForWriting.close(); helper.waitUntilExit()
            let report = String(decoding: helperOutput.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            XCTAssertEqual(helper.terminationStatus, 0, report)
            XCTAssertTrue(report.contains("health:2"), report)
            XCTAssertEqual(try version(root), "2")
        }
    }
    func testFailedCandidateHealthRestoresAndLaunchesPriorFixture() throws {
        try withFixture(candidateFails: true) { root in
            let (status, output) = try runHelper(root, action: 71)
            XCTAssertEqual(status, 42, output); XCTAssertTrue(output.contains("health:2")); XCTAssertTrue(output.contains("health:1"))
            XCTAssertEqual(try version(root), "1")
        }
    }
    func testCancellationBeforeSignalNeverSwaps() throws {
        try withFixture { root in
            let (status, _) = try runHelper(root, action: nil)
            XCTAssertEqual(status, 70); XCTAssertEqual(try version(root), "1")
        }
    }
    func testCandidateSymlinkRefusedWithoutSwap() throws {
        try withFixture(symlinkCandidate: true) { root in
            let (status, _) = try runHelper(root, action: 71)
            XCTAssertEqual(status, 65); XCTAssertEqual(try version(root), "1")
        }
    }

    func testSuccessfulTransactionCannotReplaySwap() throws {
        try withFixture { root in
            XCTAssertEqual(try runHelper(root, action: 71).0, 0)
            XCTAssertEqual(try version(root), "2")
            XCTAssertEqual(try runHelper(root, action: 71).0, 66)
            XCTAssertEqual(try version(root), "2")
        }
    }
    func testRolledBackTransactionCannotReplayRejectedCandidate() throws {
        try withFixture(candidateFails: true) { root in
            XCTAssertEqual(try runHelper(root, action: 71).0, 42)
            XCTAssertEqual(try version(root), "1")
            XCTAssertEqual(try runHelper(root, action: 71).0, 66)
            XCTAssertEqual(try version(root), "1")
        }
    }
    func testIndeterminateHealthBlocksSecondHelperWithoutForceKill() throws {
        try withFixture(candidateSlow: true) { root in
            // Known harmless dummy sleeps four seconds. Helper times out at three, then must block replay.
            let (status, _) = try runHelper(root, action: 71)
            XCTAssertEqual(status, 75)
            XCTAssertEqual(try runHelper(root, action: 71).0, 66)
            XCTAssertEqual(try version(root), "2")
            let journal = try String(contentsOf: root.appendingPathComponent(".fixture-journal"), encoding: .utf8)
            XCTAssertTrue(journal.contains("indeterminate"))
            Thread.sleep(forTimeInterval: 1.5) // allow the known finite test process to exit before fixture cleanup
        }
    }

    func testAbruptTerminationBeforeSwapAndAfterSwapFailsClosedOnReplay() throws {
        for stage in [1, 2] {
            try withFixture(faultStage: stage) { root in
                let (status, _) = try runHelper(root, action: 71)
                XCTAssertEqual(status, 9) // SIGKILL raised by the compile-time selected dummy helper on itself
                XCTAssertEqual(try version(root), stage == 1 ? "1" : "2")
                let journal = try String(contentsOf: root.appendingPathComponent(".fixture-journal"), encoding: .utf8)
                XCTAssertTrue(journal.contains("prepared"))
                XCTAssertEqual(try runHelper(root, action: 71).0, 66)
                XCTAssertEqual(try version(root), stage == 1 ? "1" : "2")
            }
        }
    }
}
