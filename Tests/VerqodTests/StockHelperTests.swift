import XCTest
@testable import Verqod

final class StockHelperTests: XCTestCase {
    private let os = OperatingSystemVersion(majorVersion: 15, minorVersion: 1, patchVersion: 0)

    private func plist(_ changes: [String: Any?] = [:], identifier: String = "test.example.app", version: String = "1.2.3") throws -> [String: Any] {
        var config: [String: Any] = [
            "TeamID": "ABCDEFGHIJ", "HostBundleIdentifier": "test.example.app", "HostExecutable": "Demo", "HostVersion": "1.2.3",
            "HelperIdentifier": "test.example.helper", "HostBuild": 7, "MinimumEpoch": 2, "MinimumSequence": 3, "MinimumLaunchableBuild": 7,
            "RootPublicKey": Data(repeating: 9, count: 32).base64EncodedString(), "ReleaseBase": "https://archives.example/releases/",
            "AssetPrefix": "Demo-", "MetadataOrigin": "https://metadata.example", "AuthorizationURL": "https://metadata.example/authorization.json",
            "ManifestURL": "https://metadata.example/manifest.json", "ManualDownloadURL": "https://example.com/download",
            "AssetRedirectHosts": [String](), "HostEntitlements": ["com.apple.security.network.client": true]]
        for (key, value) in changes { config[key] = value }
        let full: [String: Any] = ["CFBundleIdentifier": identifier, "CFBundleShortVersionString": version, "CFBundleVersion": "7",
                                   "CFBundleExecutable": "Demo", "VerqodConfiguration": config]
        let data = try PropertyListSerialization.data(fromPropertyList: full, format: .binary, options: 0)
        return try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    func testAppAndHelperReadTheSameConfiguration() throws {
        for identifier in ["test.example.app", "test.example.helper"] {
            let value = try XCTUnwrap(VerqodConfiguration.sealed(in: plist(identifier: identifier), runningOS: os))
            XCTAssertEqual(value.hostPolicy.bundleID, "test.example.app")
            XCTAssertEqual(value.minimumEpoch, 2); XCTAssertEqual(value.minimumSequence, 3)
            XCTAssertEqual(value.runningOS, "15.1.0")
            XCTAssertEqual(value.manualReleaseURL.absoluteString, "https://example.com/download")
            XCTAssertEqual(value.helperName, "VerqodHelper.app")
        }
    }

    func testABuildWithoutConfigurationHasNoUpdater() throws {
        XCTAssertNil(try VerqodConfiguration.sealed(in: ["CFBundleIdentifier": "test.example.app"], runningOS: os))
        XCTAssertNil(try VerqodConfiguration.sealedInRunningCode(), "The test runner has none")
    }

    func testAnotherAppVersionOrDamagedConfigurationIsRefused() throws {
        XCTAssertThrowsError(try VerqodConfiguration.sealed(in: plist(identifier: "test.example.other"), runningOS: os))
        XCTAssertThrowsError(try VerqodConfiguration.sealed(in: plist(version: "1.2.4"), runningOS: os))
        XCTAssertThrowsError(try VerqodConfiguration.sealed(in: ["VerqodConfiguration": "text"], runningOS: os))
        let changes: [[String: Any?]] = [["ManualDownloadURL": nil], ["ManualDownloadURL": "http://example.com/"], ["RootPublicKey": "AAAA"], ["HostBuild": 0],
                                         ["MetadataOrigin": nil], ["HelperIdentifier": "test.example.app"],
                                         ["HostEntitlements": ["com.apple.security.get-task-allow": true]]]
        for change in changes { XCTAssertThrowsError(try VerqodConfiguration.sealed(in: plist(change), runningOS: os), "\(change)") }
    }

    @MainActor func testHelperRefusesToRunOutsideASealedHelperApp() async {
        for arguments in [["helper"], ["helper", "--checkpoint-status"], ["helper", "/tmp/s", UUID().uuidString, "/tmp"],
                          ["helper", "/tmp/s", "--verqod-checkpoint-control", UUID().uuidString, "/tmp", "provision"]] {
            let result = await VerqodStockHelper.run(arguments)
            XCTAssertEqual(result, .refused)
        }
    }
}
