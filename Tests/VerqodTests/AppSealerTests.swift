import XCTest
import CryptoKit
@testable import Verqod

/// Ad-hoc signatures only: nothing here can pass doctor, so nothing may be published.
final class AppSealerTests: XCTestCase {
    private var folder: URL!, app: URL!, helper: URL!, profile: URL!

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("seal-" + UUID().uuidString)
        app = folder.appendingPathComponent("in/Demo.app")
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: folder.appendingPathComponent("out"), withIntermediateDirectories: true)
        // Any small program for this processor will do; it is never started.
        let program = folder.appendingPathComponent("program"), source = folder.appendingPathComponent("main.c")
        try Data("int main(void){return 0;}".utf8).write(to: source)
        let compiler = Process()
        compiler.executableURL = URL(fileURLWithPath: "/usr/bin/cc")
        compiler.arguments = ["-o", program.path, source.path]
        try compiler.run(); compiler.waitUntilExit()
        try XCTSkipIf(compiler.terminationStatus != 0, "No C compiler")
        helper = program
        try FileManager.default.copyItem(at: program, to: app.appendingPathComponent("Contents/MacOS/Demo"))
        profile = folder.appendingPathComponent("profile")
        try Data("not a real profile".utf8).write(to: profile)
        try save(["CFBundleIdentifier": "test.example.app", "CFBundleShortVersionString": "1.2.3", "CFBundleVersion": "7", "CFBundleExecutable": "Demo",
                  "CFBundlePackageType": "APPL", "LSMinimumSystemVersion": "14.0", "Custom": "kept"], app)
    }
    override func tearDownWithError() throws { if let folder { try FileManager.default.removeItem(at: folder) } }

    private func save(_ values: [String: Any], _ app: URL) throws {
        try PropertyListSerialization.data(fromPropertyList: values, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
    }
    private func info(_ bundle: URL) throws -> [String: Any] {
        try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: bundle.appendingPathComponent("Contents/Info.plist")), format: nil) as? [String: Any])
    }
    private func plan() -> SealingPlan {
        SealingPlan(teamID: "ABCDEFGHIJ", bundleID: "test.example.app", rootPublicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString(),
                    metadataBase: "https://metadata.example/app/", releaseBase: "https://github.com/me/app/releases/download/", assetPrefix: "app-",
                    manualDownloadURL: "https://example.com/download")
    }

    func testAppAndHelperGetTheSameUsableConfiguration() throws {
        let plan = plan(), nested = try AppSealer.assemble(app: app, plan: plan, helper: helper, profile: profile, entitlements: ["com.apple.security.network.client": true])
        let host = try info(app), inner = try info(nested)
        XCTAssertEqual(host["Custom"] as? String, "kept")
        XCTAssertEqual(inner["CFBundleIdentifier"] as? String, "test.example.app.verqod-helper")
        for values in [host, inner] {
            let loaded = try XCTUnwrap(VerqodConfiguration.sealed(in: values, runningOS: .init(majorVersion: 15, minorVersion: 0, patchVersion: 0)))
            XCTAssertEqual(loaded.hostPolicy.version, "1.2.3"); XCTAssertEqual(loaded.hostPolicy.build, 7)
            XCTAssertEqual(loaded.manifestSpec.endpoint.absoluteString, "https://metadata.example/app/manifest.json")
            XCTAssertEqual(loaded.redirectHosts, ["release-assets.githubusercontent.com"])
        }
        // Doing it again gives the same result instead of nesting twice.
        let again = try AppSealer.assemble(app: app, plan: plan, helper: helper, profile: profile, entitlements: ["com.apple.security.network.client": true])
        XCTAssertTrue(NSDictionary(dictionary: try info(again)).isEqual(to: inner))
    }

    func testUnusableChoicesAreRefusedBeforeSigning() throws {
        func refused(_ change: (inout SealingPlan) -> Void, entitlements: [String: Any] = [:], line: UInt = #line) {
            var value = plan(); change(&value)
            XCTAssertThrowsError(try AppSealer.assemble(app: app, plan: value, helper: helper, profile: profile, entitlements: entitlements), line: line)
        }
        refused { $0.metadataBase = "https://metadata.example/app" }
        refused { $0.metadataBase = "http://metadata.example/app/" }
        refused { $0.metadataBase = "https://github.com/me/app/" }
        refused { $0.rootPublicKey = "x" }
        refused { $0.helperIdentifier = "test.example.app" }
        refused({ _ in }, entitlements: ["com.apple.security.get-task-allow": true])
        let rights = folder.appendingPathComponent("rights")
        try Data("<plist><dict><key>a</key><string>$(AppIdentifierPrefix)x</string></dict></plist>".utf8).write(to: rights)
        XCTAssertThrowsError(try AppSealer.hostEntitlements(app, file: rights))
        try Data([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]).write(to: app.appendingPathComponent("Contents/MacOS/Demo"))
        refused { _ in }
    }

    private func compile(_ name: String, _ processors: [Processor]) throws -> URL {
        let compiler = Process(), output = folder.appendingPathComponent(name)
        compiler.executableURL = URL(fileURLWithPath: "/usr/bin/cc")
        compiler.arguments = processors.flatMap { ["-arch", $0.rawValue] } + ["-o", output.path, folder.appendingPathComponent("main.c").path]
        try compiler.run(); compiler.waitUntilExit()
        XCTAssertEqual(compiler.terminationStatus, 0)
        return output
    }

    func testAUniversalAppNeedsAUniversalHelperAndPinsBothHalves() throws {
        let both = try compile("both", [.arm64, .x86_64]), main = app.appendingPathComponent("Contents/MacOS/Demo")
        try FileManager.default.removeItem(at: main)
        try FileManager.default.copyItem(at: both, to: main)
        XCTAssertThrowsError(try AppSealer.assemble(app: app, plan: plan(), helper: helper, profile: profile, entitlements: [:])) {
            guard case SealingError.refused(let reason) = $0 else { return XCTFail("\($0)") }
            XCTAssertTrue(reason.contains("--arch arm64 --arch x86_64"), reason)
        }
        let signing = AppSealer.Signing(identity: "-", keychain: nil, helperProfile: profile, entitlements: nil)
        XCTAssertThrowsError(try AppSealer.seal(app: app, plan: plan(), helper: both, signing: signing, output: folder.appendingPathComponent("out/Demo.app"))) {
            guard case SealingError.doctorFoundProblems(let report) = $0 else { return XCTFail("\($0)") }
            for id in ["app.executable", "app.architecture", "helper.pin", "helper.config"] { XCTAssertEqual(report.findings.first { $0.id == id }?.status, .pass, id) }
            XCTAssertNil(report.findings.first { $0.id == "helper.architecture" })
        }
    }

    func testAnUntrustedSignatureLeavesNoOutputAndTheInputUntouched() throws {
        let before = try info(app), output = folder.appendingPathComponent("out/Demo.app")
        let signing = AppSealer.Signing(identity: "-", keychain: nil, helperProfile: profile, entitlements: nil)
        XCTAssertThrowsError(try AppSealer.seal(app: app, plan: plan(), helper: helper, signing: signing, output: output)) {
            guard case SealingError.doctorFoundProblems(let report) = $0 else { return XCTFail("\($0)") }
            // The parts seal is responsible for are right; only the identity is not.
            for id in ["config.present", "config.root_key", "config.addresses", "helper.present", "helper.pin", "helper.config", "app.contents"] {
                XCTAssertEqual(report.findings.first { $0.id == id }?.status, .pass, id)
            }
        }
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.appendingPathComponent("out").path), [])
        XCTAssertTrue(NSDictionary(dictionary: try info(app)).isEqual(to: before))
        XCTAssertFalse(FileManager.default.fileExists(atPath: app.appendingPathComponent("Contents/Helpers").path))
    }

    func testThePlanIsNeverOverwritten() throws {
        let file = folder.appendingPathComponent("verqod.json"), first = plan()
        try first.write(to: file)
        XCTAssertThrowsError(try plan().write(to: file))
        XCTAssertEqual(try SealingPlan.read(file), first)
    }
}
