import Security
import XCTest
@testable import Verqod

/// Real compiler output and ad-hoc signatures. Nothing here is started.
final class ProgramFileTests: XCTestCase {
    private var folder: URL!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("program-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

    private func run(_ tool: String, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool); process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        try process.run(); process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0, tool)
    }
    private func compile(_ name: String, _ processors: [Processor], library: Bool = false) throws -> URL {
        let source = folder.appendingPathComponent("main.c"), output = folder.appendingPathComponent(name)
        try Data("int main(void){return 0;}".utf8).write(to: source)
        try run("/usr/bin/cc", processors.flatMap { ["-arch", $0.rawValue] } + (library ? ["-dynamiclib"] : []) + ["-o", output.path, source.path])
        return output
    }
    private func changed(_ file: URL, _ change: (inout [UInt8]) -> Void) throws -> URL {
        var bytes = [UInt8](try Data(contentsOf: file)); change(&bytes)
        let output = folder.appendingPathComponent("changed-" + UUID().uuidString)
        try Data(bytes).write(to: output)
        return output
    }

    func testProcessorsOfThinAndUniversalPrograms() throws {
        XCTAssertEqual(try ProgramFile.processors(of: compile("arm", [.arm64])), [.arm64])
        XCTAssertEqual(try ProgramFile.processors(of: compile("intel", [.x86_64])), [.x86_64])
        let both = try compile("both", [.arm64, .x86_64])
        XCTAssertEqual(try ProgramFile.processors(of: both), [.arm64, .x86_64])
        XCTAssertEqual(try ProgramFile.runnableProcessors(of: both), [.arm64, .x86_64])
        let running = try XCTUnwrap(Processor.running), foreign = try XCTUnwrap(Processor.allCases.first { $0 != running })
        XCTAssertThrowsError(try ProgramFile.runnableProcessors(of: compile("foreign", [foreign])))
        let library = try compile("library", [.arm64, .x86_64], library: true)
        XCTAssertThrowsError(try ProgramFile.processors(of: library))
        XCTAssertEqual(try ProgramFile.processors(of: library, kinds: [.library]), [.arm64, .x86_64])
    }

    func testDamagedAndMisleadingHeadersAreRefused() throws {
        let both = try compile("both", [.arm64, .x86_64])
        let refused: [(String, (inout [UInt8]) -> Void)] = [
            ("no slices", { $0[7] = 0 }), ("more slices than processors", { $0[7] = 3 }), ("huge count", { $0[4] = 0xFF }),
            ("same processor twice", { $0.replaceSubrange(28..<32, with: $0[8..<12]) }),
            ("table and slice disagree", { let first = Array($0[8..<12]); $0.replaceSubrange(8..<12, with: $0[28..<32]); $0.replaceSubrange(28..<32, with: first) }),
            ("overlapping slices", { $0.replaceSubrange(36..<40, with: $0[16..<20]) }),
            ("slice past the end", { $0[20] = 0x7F }), ("slice inside the table", { $0.replaceSubrange(16..<20, with: [0, 0, 0, 0]) }),
            ("64-bit table", { $0[3] = 0xBF }), ("cut short", { $0.removeLast($0.count - 40) })]
        for (name, change) in refused { XCTAssertThrowsError(try ProgramFile.processors(of: changed(both, change)), name) }
        for text in ["", "#!/bin/sh\necho this is a script, not a program\n"] {
            let file = folder.appendingPathComponent("script"); try Data(text.utf8).write(to: file)
            XCTAssertThrowsError(try ProgramFile.processors(of: file))
        }
        let link = folder.appendingPathComponent("link"), second = folder.appendingPathComponent("second")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: both)
        XCTAssertThrowsError(try ProgramFile.processors(of: link))
        try FileManager.default.linkItem(at: both, to: second)
        XCTAssertThrowsError(try ProgramFile.processors(of: both), "a second name for the same file")
    }

    /// Why one hash is not enough: macOS checks a requirement against every half.
    func testEachHalfHasItsOwnHashAndBothAreRequired() throws {
        let program = try compile("both", [.arm64, .x86_64])
        try run("/usr/bin/codesign", ["--force", "--sign", "-", "--identifier", "test.example.tool", program.path])
        let ids = try SignedSlices.codeIDs(of: program, processors: [.arm64, .x86_64])
        XCTAssertEqual(ids.count, 2); XCTAssertEqual(Set(ids.values).count, 2)

        func valid(_ codeIDs: [Processor: String]) throws -> Bool {
            var requirement: SecRequirement?, code: SecStaticCode?
            let text = SignedSlices.requirement("identifier \"test.example.tool\"", codeIDs: codeIDs)
            XCTAssertEqual(SecRequirementCreateWithString(text as CFString, [], &requirement), errSecSuccess)
            XCTAssertEqual(SecStaticCodeCreateWithPath(program as CFURL, [], &code), errSecSuccess)
            return SecStaticCodeCheckValidity(try XCTUnwrap(code), SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate), requirement) == errSecSuccess
        }
        XCTAssertTrue(try valid(ids))
        for one in ids { XCTAssertFalse(try valid([one.key: one.value])) }
        XCTAssertThrowsError(try SignedSlices.codeIDs(of: compile("arm", [.arm64]), processors: [.arm64, .x86_64]))
    }

    func testTheHelperPinHasExactlyOneFormForEachHelper() throws {
        let a = String(repeating: "a", count: 40), b = String(repeating: "b", count: 40)
        let running = try XCTUnwrap(Processor.running), other = try XCTUnwrap(Processor.allCases.first { $0 != running })
        let thin = [running: a], universal = [running: a, other: b]
        for ids in [thin, universal] { XCTAssertTrue(HelperPin.matches(HelperPin.value(for: ids), codeIDs: ids)) }
        XCTAssertTrue(HelperPin.value(for: thin) is String, "older versions read the text form")
        for pin: Any? in [nil, b, [running.rawValue: a], 7] { XCTAssertFalse(HelperPin.matches(pin, codeIDs: thin)) }
        for pin: Any? in [nil, a, [running.rawValue: a], [running.rawValue: b, other.rawValue: a], [running.rawValue: a, other.rawValue: b, "i386": a]] {
            XCTAssertFalse(HelperPin.matches(pin, codeIDs: universal))
        }
        XCTAssertFalse(HelperPin.matches([String: String](), codeIDs: [:]))
        XCTAssertFalse(HelperPin.matches("", codeIDs: [running: ""]))

        XCTAssertTrue(HelperPin.names(a, in: a)); XCTAssertTrue(HelperPin.names(a, in: HelperPin.value(for: universal)))
        XCTAssertFalse(HelperPin.names(b, in: HelperPin.value(for: universal)), "the hash of the other half")
        for (id, pin) in [(b, a as Any?), (a, nil), ("", ""), ("A" + a.dropFirst(), "A" + a.dropFirst())] { XCTAssertFalse(HelperPin.names(id, in: pin)) }
    }
}
