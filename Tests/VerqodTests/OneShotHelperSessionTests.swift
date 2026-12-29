import XCTest
import Foundation
import Security
@testable import Verqod

final class OneShotHelperSessionTests:XCTestCase {
    func testCandidateProfileAndSealedConfigurationRejectDrift() throws {
        let team="ABCDEFGHIJ",id="test.example.app",helperID=id+".helper",group=team+"."+helperID
        let certificate=Data([1,2,3]),now=Date(timeIntervalSince1970:1_800_000_000)
        let profile:[String:Any]=["TeamIdentifier":[team],"Platform":["OSX"],"ExpirationDate":now.addingTimeInterval(60),
            "DeveloperCertificates":[certificate],"Entitlements":["com.apple.application-identifier":group,
                "com.apple.developer.team-identifier":team,"keychain-access-groups":[team+".*"]]]
        XCTAssertTrue(NestedHelperIdentity.profileMatches(profile,teamID:team,helperIdentifier:helperID,certificate:certificate,now:now))
        XCTAssertFalse(NestedHelperIdentity.profileMatches(profile,teamID:team,helperIdentifier:helperID,certificate:Data([0]),now:now))
        XCTAssertFalse(NestedHelperIdentity.profileMatches(profile,teamID:team,helperIdentifier:helperID,certificate:certificate,now:now.addingTimeInterval(100)))
        XCTAssertFalse(NestedHelperIdentity.profileMatches(profile,teamID:team,helperIdentifier:helperID+".other",certificate:certificate,now:now))
        let policy=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.2.0",build:2,executable:"Host",entitlements:[:])
        let sealed:[String:Any]=["TeamID":team,"HostBundleIdentifier":id,"HostExecutable":"Host","HostVersion":"0.2.0",
            "HostBuild":UInt64(2),"HelperIdentifier":helperID,"RootPublicKey":"root","HostEntitlements":[:] as [String:Any]]
        XCTAssertTrue(NestedHelperIdentity.matchesSealedConfiguration(host:["VerqodConfiguration":sealed],helper:["VerqodConfiguration":sealed],policy:policy,helperIdentifier:helperID,expected:nil,required:true))
        var altered=sealed;altered["RootPublicKey"]="drift"
        XCTAssertFalse(NestedHelperIdentity.matchesSealedConfiguration(host:["VerqodConfiguration":sealed],helper:["VerqodConfiguration":altered],policy:policy,helperIdentifier:helperID,expected:nil,required:true))
        var mismatched=sealed;mismatched["HostEntitlements"]=["extra.entitlement":true]
        XCTAssertFalse(NestedHelperIdentity.matchesSealedConfiguration(host:["VerqodConfiguration":mismatched],helper:["VerqodConfiguration":mismatched],policy:policy,helperIdentifier:helperID,expected:nil,required:true))
        XCTAssertFalse(NestedHelperIdentity.matchesSealedConfiguration(host:[:],helper:[:],policy:policy,helperIdentifier:helperID,expected:nil,required:true))
    }

    func testCandidateMayRaiseButNeverLowerSecurityFloors() throws {
        let team="ABCDEFGHIJ",id="test.example.app",helperID=id+".helper",root=Data(repeating:7,count:32)
        let current=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.2.0",build:5,executable:"Host",entitlements:[:])
        let next=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.3.0",build:6,executable:"Host",entitlements:[:])
        let metadata="https://updates.example.org",base="https://example.org/releases/"
        let expected=try VerqodConfiguration(hostPolicy:current,officialBuild:true,rootPublicKey:root,
            minimumEpoch:2,minimumSequence:10,minimumLaunchableBuild:5,runningOS:"14.0.0",releaseBase:base,assetPrefix:"Demo-",
            maximumAssetBytes:1024,authorizationEndpoint:metadata+"/authorization.json",manifestEndpoint:metadata+"/manifest.json",
            manualReleaseURL:"https://example.org/download",redirectHosts:[],helperName:"Helper.app",helperExecutable:"Helper",
            helperIdentifier:helperID,metadataOrigin:metadata)
        func accepts(_ changes:[String:Any])->Bool {
            var sealed:[String:Any]=["TeamID":team,"HostBundleIdentifier":id,"HostExecutable":"Host","HostVersion":"0.3.0",
                "HostBuild":UInt64(6),"HelperIdentifier":helperID,"HostEntitlements":[:] as [String:Any],
                "RootPublicKey":root.base64EncodedString(),"MinimumEpoch":UInt64(2),"MinimumSequence":UInt64(10),
                "MinimumLaunchableBuild":UInt64(5),"ReleaseBase":base,"AssetPrefix":"Demo-","MetadataOrigin":metadata,
                "AuthorizationURL":metadata+"/authorization.json","ManifestURL":metadata+"/manifest.json"]
            for (key,value) in changes{sealed[key]=value}
            return NestedHelperIdentity.matchesSealedConfiguration(host:["VerqodConfiguration":sealed],
                helper:["VerqodConfiguration":sealed],policy:next,helperIdentifier:helperID,expected:expected,required:true)
        }
        XCTAssertTrue(accepts([:]))
        for (key,lower,higher) in [("MinimumEpoch",1,3),("MinimumSequence",9,11),("MinimumLaunchableBuild",4,6)] {
            XCTAssertFalse(accepts([key:UInt64(lower)]),"lowered \(key)")
            XCTAssertTrue(accepts([key:UInt64(higher)]),"raised \(key)")
            XCTAssertFalse(accepts([key:"6"]),"mistyped \(key)")
        }
        XCTAssertFalse(accepts(["MinimumLaunchableBuild":UInt64(7)]),"floor above the candidate's own build")
        // The authorization that installs a release must satisfy its floors.
        func fits(epoch:UInt64,sequence:UInt64)->Bool {
            NestedHelperIdentity.raisesOrKeepsFloors(["MinimumEpoch":UInt64(3),"MinimumSequence":UInt64(20),"MinimumLaunchableBuild":UInt64(5)],
                expected:expected,candidateBuild:6,satisfiableFloors:(epoch:epoch,sequence:sequence))
        }
        XCTAssertTrue(fits(epoch:3,sequence:20))
        XCTAssertFalse(fits(epoch:2,sequence:20))
        XCTAssertFalse(fits(epoch:3,sequence:19))
        XCTAssertFalse(NestedHelperIdentity.matchesSealedConfiguration(host:[:],helper:[:],policy:next,
            helperIdentifier:helperID,expected:expected,required:true),"an update needs a sealed configuration")
        // Trust roots and origins stay exactly pinned.
        XCTAssertFalse(accepts(["RootPublicKey":Data(repeating:8,count:32).base64EncodedString()]))
        XCTAssertFalse(accepts(["MetadataOrigin":"https://other.example.org"]))
    }

    func testApprovedSignedSyntheticNestedHelperIdentity() throws {
        let env=ProcessInfo.processInfo.environment
        guard let path=env["NATIVE_UPDATER_TEST_LIVE_LS_BUNDLE"],env["NATIVE_UPDATER_TEST_LAUNCHSERVICES"]=="1",
              let team=env["NATIVE_UPDATER_TEST_TEAM"],let id=env["NATIVE_UPDATER_TEST_BUNDLE_ID"] else{throw XCTSkip("Opt-in signed synthetic nested DPK helper fixture")}
        let policy=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.2.0",build:2,executable:"FixtureHost",entitlements:[:])
        let app=URL(fileURLWithPath:path)
        let helperID="dev.keynod.updater.anchor.fixture"
        let proof=try NestedHelperIdentity.verify(inHost:app,policy:policy,helperName:"AnchorHelper.app",helperExecutable:"AnchorOwner",helperIdentifier:helperID)
        XCTAssertEqual(proof.codeID.count,40)
        XCTAssertThrowsError(try NestedHelperIdentity.verify(inHost:app,policy:policy,helperName:"AnchorHelper.app",helperExecutable:"AnchorOwner",helperIdentifier:id+".wrong"))
        XCTAssertThrowsError(try NestedHelperIdentity.verify(inHost:app,policy:policy,helperName:"Missing.app",helperExecutable:"AnchorOwner",helperIdentifier:helperID))
        XCTAssertThrowsError(try NestedHelperIdentity.verify(inHost:app,policy:policy,helperName:"AnchorHelper.app",helperExecutable:"AnchorOwner",helperIdentifier:helperID,requireSealedConfiguration:true))
    }

    func testHelperEntitlementsPermitOnlyDedicatedGroupAndRejectWeakRuntimeExceptions() {
        let team="ABCDEFGHIJ",identifier="test.example.helper",group=team+"."+identifier
        let good:[String:Any]=["com.apple.application-identifier":group,"keychain-access-groups":[group]]
        XCTAssertTrue(NestedHelperIdentity.validHelperEntitlements(good,teamID:team,helperIdentifier:identifier))
        for (key,value) in [("keychain-access-groups",[group,"vault.group"] as Any),("com.apple.application-identifier","wrong" as Any),
                            ("com.apple.security.get-task-allow",true as Any),("com.apple.security.cs.disable-library-validation",true as Any)] {
            var altered=good;altered[key]=value
            XCTAssertFalse(NestedHelperIdentity.validHelperEntitlements(altered,teamID:team,helperIdentifier:identifier))
        }
    }

    private func fixture(sourceOverride:String?=nil,_ body:(URL,String)throws->Void)throws {
        let folder=FileManager.default.temporaryDirectory.appendingPathComponent("verqod-child-"+UUID().uuidString)
        try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:folder)}
        var source=URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Fixtures/Phase4Peer/peer.c")
        if let sourceOverride {
            source=folder.appendingPathComponent("early.c")
            try sourceOverride.write(to:source,atomically:true,encoding:.utf8)
        }
        let file=folder.appendingPathComponent("Helper")
        for (bin,args) in [("/usr/bin/clang",[source.path,"-o",file.path]),("/usr/bin/codesign",["--force","--sign","-","--identifier","test.example.verqod.helper",file.path])] {
            let p=Process();p.executableURL=URL(fileURLWithPath:bin);p.arguments=args
            p.standardOutput=FileHandle.nullDevice;p.standardError=FileHandle.nullDevice
            try p.run();p.waitUntilExit();guard p.terminationStatus==0 else{throw UpdateError.invalidConfiguration}
        }
        var code:SecStaticCode?,info:CFDictionary?
        guard SecStaticCodeCreateWithPath(file as CFURL,[],&code)==errSecSuccess,let code,
              SecCodeCopySigningInformation(code,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let hash=(info as? [String:Any])?[kSecCodeInfoUnique as String] as? Data,hash.count==20
            else{throw UpdateError.invalidSignature}
        try body(file,hash.map{String(format:"%02x",$0)}.joined())
    }
    func testSuspendedOwnedHelperAuthenticatesAndCanSafelyAbortWhileHostLives() throws {
        try fixture { file,hash in
            let gate=UpdateAdmissionGate()
            let drain=try XCTUnwrap(gate.beginDrain());XCTAssertTrue(gate.seal(drain))
            let session=try OneShotHelperSession.launchFixture(executable:file,requirement:"identifier \"test.example.verqod.helper\"",
                codeID:hash,transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32),gate:gate,drain:drain)
            XCTAssertFalse(gate.cancel(drain),"ordinary cancel cannot reopen committed handoff")
            XCTAssertNil(gate.admit())
            XCTAssertTrue(session.abortWhileHostAlive())
            XCTAssertNotNil(gate.admit())
        }
    }
    func testEarlyExitingOwnedHelperFailsWithoutFullPeerTimeout() throws {
        try fixture(sourceOverride:"#include <unistd.h>\nint main(void){char b[32];read(0,b,32);return 78;}") { file,hash in
            let gate=UpdateAdmissionGate()
            let drain=try XCTUnwrap(gate.beginDrain());XCTAssertTrue(gate.seal(drain))
            let start=DispatchTime.now().uptimeNanoseconds
            XCTAssertThrowsError(try OneShotHelperSession.launchFixture(executable:file,requirement:"identifier \"test.example.verqod.helper\"",
                codeID:hash,transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32),gate:gate,drain:drain))
            XCTAssertLessThan(DispatchTime.now().uptimeNanoseconds-start,4_000_000_000)
            XCTAssertNotNil(gate.admit())
        }
    }
    func testWrongSuspendedHelperCodeHashRefusesBeforeHandoffAndReopens() throws {
        try fixture { file,_ in
            let gate=UpdateAdmissionGate()
            let drain=try XCTUnwrap(gate.beginDrain());XCTAssertTrue(gate.seal(drain))
            XCTAssertThrowsError(try OneShotHelperSession.launchFixture(executable:file,requirement:"identifier \"test.example.verqod.helper\"",
                codeID:String(repeating:"0",count:40),transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32),gate:gate,drain:drain))
            XCTAssertNotNil(gate.admit())
        }
    }
}
