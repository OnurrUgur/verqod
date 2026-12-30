import Foundation
import XCTest
@testable import Verqod

final class HelperMaterialTests:XCTestCase {
    private let grant=Data([1,2,3]),manifest=Data([4,5,6]),asset=Data(repeating:0x53,count:32)
    func testExactMaterialRoundTripAndBounds() throws {
        let dir=try HelperMaterial.write(authorization:grant,manifest:manifest,asset:asset,maximumAssetBytes:40)
        defer{try? FileManager.default.removeItem(at:dir)}
        let result=try HelperMaterial.read(directory:dir,maximumAssetBytes:40)
        XCTAssertEqual(result.authorization,grant);XCTAssertEqual(result.manifest,manifest);XCTAssertEqual(try result.asset.data(maximum:32),asset)
        XCTAssertThrowsError(try HelperMaterial.read(directory:dir,maximumAssetBytes:31))
        XCTAssertThrowsError(try HelperMaterial.write(authorization:grant,manifest:manifest,asset:asset,maximumAssetBytes:31))
    }
    func testAnUnusedDownloadIsRemovedOnlyWhenItIsExactlyOurs() throws {
        let dir=try HelperMaterial.write(authorization:grant,manifest:manifest,asset:asset,maximumAssetBytes:40)
        defer{try? FileManager.default.removeItem(at:dir)}
        XCTAssertThrowsError(try HelperMaterial.removeUnused(directory:dir,authorization:grant,manifest:manifest,assetBytes:asset.count,assetSHA256:sha256Hex(grant)))
        XCTAssertThrowsError(try HelperMaterial.removeUnused(directory:dir,authorization:grant,manifest:grant,assetBytes:asset.count,assetSHA256:sha256Hex(asset)))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath:dir.path).count,3)
        try HelperMaterial.removeUnused(directory:dir,authorization:grant,manifest:manifest,assetBytes:asset.count,assetSHA256:sha256Hex(asset))
        XCTAssertFalse(FileManager.default.fileExists(atPath:dir.path))
    }
    func testLaterChangesInTheFolderDoNotReachAnAssetThatWasRead() throws {
        let large=Data((0..<3_000_000).map{UInt8(truncatingIfNeeded:$0)})
        let dir=try HelperMaterial.write(authorization:grant,manifest:manifest,asset:large,maximumAssetBytes:large.count)
        defer{try? FileManager.default.removeItem(at:dir)}
        let result=try HelperMaterial.read(directory:dir,maximumAssetBytes:large.count)
        let handle=try FileHandle(forWritingTo:dir.appendingPathComponent("asset.aar"))
        try handle.write(contentsOf:Data(repeating:0,count:100));try handle.close()
        XCTAssertEqual(try result.asset.data(maximum:large.count),large)
        XCTAssertEqual(result.asset.sha256,sha256Hex(large))
        XCTAssertThrowsError(try result.removeAfterTerminalOutcome())
    }
    func testTerminalCleanupOnlyRemovesExactPreviouslyReadMaterial() throws {
        let dir=try HelperMaterial.write(authorization:grant,manifest:manifest,asset:asset,maximumAssetBytes:40)
        defer{try? FileManager.default.removeItem(at:dir)}
        let original=try HelperMaterial.read(directory:dir,maximumAssetBytes:40)
        let target=dir.appendingPathComponent("asset.aar")
        try FileManager.default.removeItem(at:target)
        try asset.write(to:target)
        try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:target.path)
        XCTAssertThrowsError(try original.removeAfterTerminalOutcome())
        XCTAssertTrue(FileManager.default.fileExists(atPath:target.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath:dir.appendingPathComponent("manifest.json").path))
        let current=try HelperMaterial.read(directory:dir,maximumAssetBytes:40)
        try current.removeAfterTerminalOutcome()
        XCTAssertFalse(FileManager.default.fileExists(atPath:dir.path))
    }

    func testRejectsSymlinkUnexpectedFileAndLooseDirectory() throws {
        let dir=try HelperMaterial.write(authorization:grant,manifest:manifest,asset:asset,maximumAssetBytes:40)
        let fm=FileManager.default;defer{try? fm.removeItem(at:dir)}
        let extra=dir.appendingPathComponent("unexpected")
        try Data([0]).write(to:extra)
        XCTAssertThrowsError(try HelperMaterial.read(directory:dir,maximumAssetBytes:40))
        try fm.removeItem(at:extra)
        let target=dir.appendingPathComponent("asset.aar")
        try fm.removeItem(at:target)
        try fm.createSymbolicLink(at:target,withDestinationURL:dir.appendingPathComponent("manifest.json"))
        XCTAssertThrowsError(try HelperMaterial.read(directory:dir,maximumAssetBytes:40))
        try fm.removeItem(at:target);try asset.write(to:target)
        try fm.setAttributes([.posixPermissions:0o600],ofItemAtPath:target.path)
        try fm.setAttributes([.posixPermissions:0o755],ofItemAtPath:dir.path)
        XCTAssertThrowsError(try HelperMaterial.read(directory:dir,maximumAssetBytes:40))
    }
}
