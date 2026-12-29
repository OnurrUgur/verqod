import XCTest
import Foundation
import CryptoKit
import Darwin
@testable import Verqod

/// Opt-in bridge to the actual consumer packaging script. The toy manifest
/// authenticates only this private unsigned output; no install or launch.
final class PackagingArchiveTests:XCTestCase {
    func testActualPackagedArchiveParsesAndStagesExactBytesModesAndPaths() throws {
        let env=ProcessInfo.processInfo.environment
        guard env["VERQOD_TEST_PACKAGED_AAR"] != nil || env["VERQOD_TEST_PACKAGED_APP"] != nil
            else{throw XCTSkip("Opt-in actual consumer packaging output")}
        let archiveURL=URL(fileURLWithPath:try XCTUnwrap(env["VERQOD_TEST_PACKAGED_AAR"]))
        let app=URL(fileURLWithPath:try XCTUnwrap(env["VERQOD_TEST_PACKAGED_APP"]))
        XCTAssertEqual(app.lastPathComponent,"Keynod.app")
        let bytes=try Data(contentsOf:archiveURL)
        let now:Int64=1_800_000_000
        let key=Curve25519.Signing.PrivateKey()
        let policy=try UpdatePolicy(product:"test.example.packaging",channel:"stable",officialBuild:true,
            publicKey:key.publicKey.rawRepresentation,installedVersion:"0.1.0",installedBuild:1,runningOS:"14.4.0",
            releaseBase:"https://fixture.example/releases/",assetPrefix:"Fixture-",assetExtension:"aar",
            maximumArchiveSize:64*1024*1024,minimumSequence:1,checkpoint:.firstUse)
        func checked(_ bytes:Data)throws->CheckedArchive {
            let m=ReleaseManifest(product:"test.example.packaging",channel:"stable",version:"0.2.0",build:2,sequence:2,
                issuedAt:now-60,expiresAt:now+3600,minimumOS:"14.0.0",
                assetURL:"https://fixture.example/releases/v0.2.0/Fixture-0.2.0.aar",assetSize:UInt64(bytes.count),sha256:sha256Hex(bytes))
            let payload=try m.canonicalBytes()
            let envelope=try SignedEnvelope(keyID:policy.keyID,payload:payload,signature:key.signature(for:ReleaseManifest.signingBytes(payload))).canonicalBytes()
            guard case .available(let release)=try policy.verify(envelope:envelope,now:now) else{throw UpdateError.invalidManifest}
            return try ArchiveIntegrity.verify(bytes,for:release,now:now)
        }
        let parsed=try AARFixtureReader.read(checked:checked(bytes),root:"Keynod.app",limits:.production,now:now)
        let stage=try FixtureStage.create(from:parsed)
        defer{try? FileManager.default.removeItem(at:stage.root)}
        try stage.verifyExactContents(parsed)
        var actualPaths:Set<String>=["Keynod.app"]
        let walk=try XCTUnwrap(FileManager.default.enumerator(atPath:app.path))
        while let relative=walk.nextObject() as? String {actualPaths.insert("Keynod.app/"+relative)}
        let archivePaths=Set(parsed.entries.map{$0.components.joined(separator:"/")})
        XCTAssertEqual(archivePaths,actualPaths)
        for entry in parsed.entries {
            let path=entry.components.dropFirst().reduce(app){$0.appendingPathComponent($1)}
            var st=stat()
            XCTAssertEqual(lstat(path.path,&st),0)
            XCTAssertEqual(st.st_mode&0o7777,mode_t(entry.mode))
            if case .file(let size,let sha256)=entry.content {
                XCTAssertEqual(st.st_mode&S_IFMT,S_IFREG)
                let data=try Data(contentsOf:path);XCTAssertEqual(data.count,size);XCTAssertEqual(sha256Hex(data),sha256)
            }else{XCTAssertEqual(st.st_mode&S_IFMT,S_IFDIR)}
        }
        XCTAssertTrue(archivePaths.contains("Keynod.app/Contents/MacOS/Keynod"))
        XCTAssertTrue(archivePaths.contains("Keynod.app/Contents/Helpers/VerqodHelper.app/Contents/MacOS/VerqodHelper"))
        // Re-sign the malformed bytes with the harmless ephemeral key to test
        // parser rejection, rather than allowing the hash check to mask it.
        XCTAssertThrowsError(try AARFixtureReader.read(checked:checked(bytes+Data([0xDE,0xAD,0xBE,0xEF])),root:"Keynod.app",limits:.production,now:now))
        let extraURL=URL(fileURLWithPath:try XCTUnwrap(env["VERQOD_TEST_PACKAGED_EXTRA_FIELD_AAR"]))
        let extra=try Data(contentsOf:extraURL)
        XCTAssertThrowsError(try AARFixtureReader.read(checked:checked(extra),root:"Keynod.app",limits:.production,now:now))
    }
}
