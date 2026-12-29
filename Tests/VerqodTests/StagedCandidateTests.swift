import XCTest
import Foundation
import CryptoKit
import AppleArchive
import System
import Darwin
@testable import Verqod

final class StagedCandidateTests: XCTestCase {
    private func archive(_ app:URL, root:String, folder:URL) throws -> Data {
        let url=folder.appendingPathComponent("fixture.aar")
        guard let stream=ArchiveByteStream.fileStream(path:FilePath(url.path),mode:.writeOnly,options:[.create,.exclusiveCreate],permissions:FilePermissions(rawValue:0o600)),
              let writer=ArchiveStream.encodeStream(writingTo:stream,threadCount:1) else{throw UpdateError.invalidArchiveForTest}
        let fm=FileManager.default
        func write(_ path:String,_ bytes:Data?,_ mode:UInt64)throws {
            let h=ArchiveHeader()
            h.append(.string(key:ArchiveHeader.FieldKey("PAT"),value:path))
            h.append(.uint(key:ArchiveHeader.FieldKey("TYP"),value:UInt64((bytes==nil ? ArchiveHeader.EntryType.directory:.regularFile).rawValue)))
            h.append(.uint(key:ArchiveHeader.FieldKey("MOD"),value:mode))
            if let bytes {h.append(.blob(key:ArchiveHeader.FieldKey("DAT"),size:UInt64(bytes.count)))}
            try writer.writeHeader(h)
            if let bytes,!bytes.isEmpty {try bytes.withUnsafeBytes{try writer.writeBlob(key:ArchiveHeader.FieldKey("DAT"),from:$0)}}
        }
        try write(root,nil,0o755)
        for path in try fm.subpathsOfDirectory(atPath:app.path).sorted() {
            let child=app.appendingPathComponent(path), attrs=try fm.attributesOfItem(atPath:child.path)
            switch attrs[.type] as? FileAttributeType {
            case .typeDirectory: try write(root+"/"+path,nil,0o755)
            case .typeRegular:
                let mode=(attrs[.posixPermissions] as? NSNumber)?.uint64Value ?? 0
                try write(root+"/"+path,Data(contentsOf:child),mode & 0o111 != 0 ? 0o755:0o644)
            default: throw UpdateError.invalidManifest
            }
        }
        try writer.close();try stream.close()
        return try Data(contentsOf:url)
    }
    private func withPrepared(independentHelper:Bool=false,_ body:(StagedUpdateCandidate,URL,ApplicationBundlePolicy,ApplicationBundlePolicy,Int64)throws->Void) throws {
        let env=ProcessInfo.processInfo.environment
        guard let old=env["NATIVE_UPDATER_TEST_SIGNED_BUNDLE"],let new=env["NATIVE_UPDATER_TEST_CANDIDATE_BUNDLE"],
              let team=env["NATIVE_UPDATER_TEST_TEAM"],let id=env["NATIVE_UPDATER_TEST_BUNDLE_ID"],
              let exec=env["NATIVE_UPDATER_TEST_EXECUTABLE"] else{throw XCTSkip("Two authorized signed fixture apps needed")}
        let fm=FileManager.default, folder=fm.temporaryDirectory.appendingPathComponent("candidate-test-"+UUID().uuidString).resolvingSymlinksInPath()
        try fm.createDirectory(at:folder,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700]);defer{try? fm.removeItem(at:folder)}
        let root="Fixture.app", installed=folder.appendingPathComponent(root)
        let copy=Process();copy.executableURL=URL(fileURLWithPath:"/usr/bin/ditto");copy.arguments=[old,installed.path];try copy.run();copy.waitUntilExit()
        XCTAssertEqual(copy.terminationStatus,0)
        let payload=try archive(URL(fileURLWithPath:new),root:root,folder:folder)
        let key=Curve25519.Signing.PrivateKey(),now=Int64(Date().timeIntervalSince1970)
        let policy=try UpdatePolicy(product:id,channel:"stable",officialBuild:true,publicKey:key.publicKey.rawRepresentation,
            installedVersion:"0.1.0",installedBuild:1,runningOS:"14.0.0",releaseBase:"https://test.example/releases/",
            assetPrefix:"Fixture-",assetExtension:"aar",minimumSequence:2,checkpoint:.firstUse)
        let m=ReleaseManifest(product:id,channel:"stable",version:"0.2.0",build:2,sequence:2,issuedAt:now-60,expiresAt:now+900,
            minimumOS:"14.0.0",assetURL:"https://test.example/releases/v0.2.0/Fixture-0.2.0.aar",assetSize:UInt64(payload.count),sha256:sha256Hex(payload))
        let bytes=try m.canonicalBytes()
        let envelope=try SignedEnvelope(keyID:policy.keyID,payload:bytes,signature:key.signature(for:ReleaseManifest.signingBytes(bytes))).canonicalBytes()
        guard case .available(let release)=try policy.verify(envelope:envelope,now:now) else{return XCTFail("missing release")}
        let checked=try ArchiveIntegrity.verify(.copy(of:payload),for:release,now:now)
        let current=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.1.0",build:1,executable:exec,entitlements:[:])
        let candidate=try ApplicationBundlePolicy(teamID:team,bundleID:id,version:"0.2.0",build:2,executable:exec,entitlements:[:])
        let staged:StagedUpdateCandidate
        if independentHelper {
            final class FixtureAnchor:AnchorBackend {
                var current:Data?
                func read()throws->Data?{current}
                func replace(expected:Data?,with value:Data)throws {
                    guard expected==current else{throw UpdateError.checkpointUnavailable};current=value
                }
            }
            let offline=Curve25519.Signing.PrivateKey()
            let authority=try RootKeyAuthority(product:id,rootPublicKey:offline.publicKey.rawRepresentation,minimumEpoch:1,minimumSequence:2)
            let grant=KeyAuthorization(schema:1,product:id,channel:"stable",epoch:1,onlinePublicKey:key.publicKey.rawRepresentation,
                minimumSequence:2,maximumSequence:10,issuedAt:now-60,expiresAt:now+1800)
            let grantBytes=try grant.canonicalBytes()
            let authorization=try SignedEnvelope(keyID:sha256Hex(offline.publicKey.rawRepresentation),payload:grantBytes,
                signature:offline.signature(for:KeyAuthorization.signingBytes(grantBytes))).canonicalBytes()
            let directory=folder.appendingPathComponent("helper-anchor")
            try fm.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
            let anchor=ProtectedAnchorCoordinator(directory:directory,authority:authority,backend:FixtureAnchor(),policy:{ online,floor,state in
                try UpdatePolicy(product:id,channel:"stable",officialBuild:true,publicKey:online,
                    installedVersion:"0.1.0",installedBuild:1,runningOS:"14.0.0",releaseBase:"https://test.example/releases/",
                    assetPrefix:"Fixture-",assetExtension:"aar",minimumSequence:floor,checkpoint:state)
            })
            try anchor.provision(authorization:authorization,now:now)
            var tampered=payload;tampered[0]^=1
            XCTAssertThrowsError(try HelperReleasePreparation.stage(anchor:anchor,authorization:authorization,
                manifestEnvelope:envelope,asset:.copy(of:tampered),installed:installed,current:current,now:now))
            XCTAssertThrowsError(try HelperReleasePreparation.stage(anchor:anchor,authorization:authorization,
                manifestEnvelope:envelope+Data([0]),asset:.copy(of:payload),installed:installed,current:current,now:now))
            staged=try HelperReleasePreparation.stage(anchor:anchor,authorization:authorization,
                manifestEnvelope:envelope,asset:.copy(of:payload),installed:installed,current:current,now:now)
            XCTAssertEqual(staged.verifiedRelease.checkpoint,release.checkpoint)
            try anchor.withCurrent(staged.verifiedRelease,now:now){}
        } else {
            staged=try StagedUpdateCandidate.prepare(archive:checked,installed:installed,root:root,current:current,candidate:candidate,now:now)
        }
        try body(staged,installed,current,candidate,now)
    }
    func testVerifiedArchiveIsBoundToExactStagedSignedBundleBeforeCommit() throws {
        try withPrepared { staged,_,_,_,now in
            try staged.revalidate(now:now)
            XCTAssertNotEqual(staged.prior.bundle.codeID,staged.candidate.bundle.codeID)
            try Data("changed".utf8).write(to:staged.stagedAppURL.appendingPathComponent("Contents/Resources/version.txt"))
            XCTAssertThrowsError(try staged.revalidate(now:now))
            XCTAssertThrowsError(try staged.revalidate(now:now+901))
        }
    }

    func testRootlessAtomicExchangeAndExplicitRollbackOfSignedFixtures() throws {
        try withPrepared { staged, installed,current,candidate,now in
            let operation=try RootlessInstallTransaction.prepare(staged,minimumLaunchableBuild:1)
            let outcome=operation.swap(now:{now},authorize:{})
            XCTAssertEqual(outcome,.pendingHealth)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:candidate),staged.candidate)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:staged.stagedAppURL,policy:current),staged.prior)
            XCTAssertEqual(operation.inspect(candidateProcess:.knownStopped),.rollbackRequired)
            XCTAssertEqual(operation.rollbackStoppedCandidate(restorePriorHealth:{true}),.restoredPrior)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:current),staged.prior)
            XCTAssertEqual(operation.inspect(candidateProcess:.knownStopped),.rolledBack)
        }
    }

    func testRootlessCommitOnlyAfterAuthenticatedHealthAndNoRollbackAfterCommit() throws {
        try withPrepared { staged, installed,_,candidate,now in
            let operation=try RootlessInstallTransaction.prepare(staged,minimumLaunchableBuild:1)
            XCTAssertEqual(operation.commitAuthenticatedCandidate(),.needsRecovery)
            XCTAssertEqual(operation.swap(now:{now},authorize:{}),.pendingHealth)
            XCTAssertEqual(operation.inspect(candidateProcess:.authenticatedReady),.commitRequired)
            XCTAssertEqual(operation.commitAuthenticatedCandidate(),.committed)
            XCTAssertEqual(operation.rollbackStoppedCandidate(restorePriorHealth:{true}),.needsRecovery)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:candidate),staged.candidate)
        }
    }
    func testRollbackBelowSecurityFloorIsDeniedWithoutExchanging() throws {
        try withPrepared { staged,installed,_,candidate,now in
            let op=try RootlessInstallTransaction.prepare(staged,minimumLaunchableBuild:2)
            XCTAssertEqual(op.swap(now:{now},authorize:{}),.pendingHealth)
            XCTAssertEqual(op.rollbackStoppedCandidate(restorePriorHealth:{XCTFail("must not launch revoked prior");return true}),.needsRecovery)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:candidate),staged.candidate)
        }
    }
    func testFailureAfterActualExchangeIsUnknownNotSafeRetry() throws {
        try withPrepared { staged, installed,_,candidate,now in
            let operation=try RootlessInstallTransaction.prepare(staged,minimumLaunchableBuild:1)
            let outcome=operation.swap(now:{now},authorize:{},afterExchangeForTest:{throw UpdateError.checkpointUnavailable})
            XCTAssertEqual(outcome,.needsRecovery)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:candidate),staged.candidate)
            XCTAssertEqual(operation.inspect(candidateProcess:.knownStopped),.rollbackRequired)
            XCTAssertEqual(operation.swap(now:{now},authorize:{}),.needsRecovery)
        }
    }
    /// Only opt in on an interactive test Mac with the approved harmless signed
    /// dummy bundles. A stdout marker is fixture evidence, NOT production health
    /// authentication. No product app or user vault is ever launched.
    func testRootlessExchangeRelaunchAndRestoreViaLaunchServices() throws {
        guard ProcessInfo.processInfo.environment["NATIVE_UPDATER_TEST_LAUNCHSERVICES"] == "1" else {
            throw XCTSkip("LaunchServices fixture is explicitly opt-in")
        }
        try withPrepared { staged,installed,current,candidate,now in
            // This is only a DEBUG fixture proof: we independently verify the
            // signed local fixture, its unique stdout marker, and that neither
            // its registered instances nor exact kernel executable are live.
            // It never substitutes for production authenticated stopped proof.
            let executable=installed.appendingPathComponent("Contents/MacOS").appendingPathComponent(current.executable)
            func exactFixtureIsStopped()->Bool {
                let estimated=proc_listallpids(nil,0)
                guard estimated>0,estimated<8192 else{return false}
                var pids=[pid_t](repeating:0,count:Int(estimated)+256)
                let count=pids.withUnsafeMutableBytes{proc_listallpids($0.baseAddress,Int32($0.count))}
                guard count>=0,count<pids.count else{return false}
                for pid in pids.prefix(Int(count)) where pid>0 {
                    var name=[CChar](repeating:0,count:256)
                    let nameResult=name.withUnsafeMutableBytes{proc_name(pid,$0.baseAddress,UInt32($0.count))}
                    guard nameResult>0,String(cString:name)==current.executable else{continue}
                    var path=[CChar](repeating:0,count:4096)
                    let pathResult=path.withUnsafeMutableBytes{proc_pidpath(pid,$0.baseAddress,UInt32($0.count))}
                    // A matching basename with unknown kernel path is not
                    // dismissed as stopped. No unrelated process is signaled.
                    guard pathResult>0 else{return false}
                    if URL(fileURLWithPath:String(cString:path)).resolvingSymlinksInPath().path==executable.path{return false}
                }
                return true
            }
            func launch(_ version:Int)throws {
                let marker=installed.deletingLastPathComponent().appendingPathComponent("health-\(version)-"+UUID().uuidString)
                let errors=marker.appendingPathExtension("err")
                let process=Process()
                process.executableURL=URL(fileURLWithPath:"/usr/bin/open")
                process.arguments=["-n","-g","-W","-a",installed.path,"--stdout",marker.path,
                                   "--stderr",errors.path,"--args","--health"]
                process.standardOutput=FileHandle.nullDevice
                let commandErrors=Pipe()
                process.standardError=commandErrors
                try process.run()
                let deadline=DispatchTime.now().uptimeNanoseconds+15_000_000_000
                while process.isRunning && DispatchTime.now().uptimeNanoseconds<deadline {
                    Thread.sleep(forTimeInterval:0.02)
                }
                if process.isRunning {
                    process.terminate()
                    XCTFail("DEBUG fixture open -W timeout for health version \(version)")
                    throw UpdateError.invalidTransition
                }
                let commandStderr=String(decoding:commandErrors.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)
                let expected="health:\(version)\n"
                let output=(try? String(contentsOf:marker,encoding:.utf8)) ?? "<missing health marker>"
                let stderr=(try? String(contentsOf:errors,encoding:.utf8)) ?? "<missing stderr marker>"
                let versionPolicy=version==1 ? current:candidate
                let exact=try NotarizedApplicationVerifier.verify(at:installed,policy:versionPolicy)
                let signedExpected=version==1 ? staged.prior:staged.candidate
                let stopped=RegisteredInstanceQuiescence.wait(timeoutMilliseconds:2000){
                    exactFixtureIsStopped() && RegisteredInstanceQuiescence.wait(bundleID:current.bundleID)
                }
                let quickExitRace=process.terminationStatus==1 &&
                    commandStderr.contains("initial call to kevent() failed: No such process")
                guard (process.terminationStatus==0 || quickExitRace),
                      output==expected,stderr.isEmpty,exact==signedExpected,stopped else{
                    XCTFail("DEBUG fixture open -W health \(version): status=\(process.terminationStatus), stdout=\(output.debugDescription), child stderr=\(stderr.debugDescription), open stderr=\(commandStderr.debugDescription), stopped=\(stopped)")
                    throw UpdateError.invalidTransition
                }
                if process.terminationStatus==1 {
                    // LaunchServices open -W can report failure when a very
                    // fast inert CLI fixture already completed. Preserve the
                    // diagnostic and rely only on the three independent DEBUG
                    // facts above, not the command's unreliable wait status.
                    print("DEBUG fixture open -W quick-exit race, independently verified marker/signature/kernel stop: \(commandStderr.debugDescription)")
                }
            }
            try launch(1)
            let op=try RootlessInstallTransaction.prepare(staged,minimumLaunchableBuild:1)
            XCTAssertEqual(op.swap(now:{now},authorize:{}),.pendingHealth)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:candidate),staged.candidate)
            try launch(2)
            // open -W returned after the inert fixture stopped; deliberately
            // exercise rollback rather than treating stdout as trusted health.
            XCTAssertEqual(op.inspect(candidateProcess:.knownStopped),.rollbackRequired)
            XCTAssertEqual(op.rollbackStoppedCandidate(restorePriorHealth:{
                try launch(1); return true
            }),.restoredPrior)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:current),staged.prior)
        }
    }

    func testHelperBindingRejectsDifferentReleasePathOrInstalledCodeBeforeSwap() throws {
        try withPrepared { staged,installed,_,_,_ in
            let tx=UUID()
            let digest=staged.authenticatedReleaseDigest
            XCTAssertEqual(digest.count,32)
            XCTAssertTrue(staged.matchesHostBinding(HostInstallBinding.fixture(transaction:tx,releaseDigest:digest,
                application:installed,priorCodeID:staged.prior.bundle.codeID,device:staged.prior.bundle.device,inode:staged.prior.bundle.inode)))
            XCTAssertFalse(staged.matchesHostBinding(HostInstallBinding.fixture(transaction:tx,releaseDigest:Data(repeating:0,count:32),
                application:installed,priorCodeID:staged.prior.bundle.codeID,device:staged.prior.bundle.device,inode:staged.prior.bundle.inode)))
            XCTAssertFalse(staged.matchesHostBinding(HostInstallBinding.fixture(transaction:tx,releaseDigest:digest,
                application:staged.stagedAppURL,priorCodeID:staged.prior.bundle.codeID,device:staged.prior.bundle.device,inode:staged.prior.bundle.inode)))
            XCTAssertFalse(staged.matchesHostBinding(HostInstallBinding.fixture(transaction:tx,releaseDigest:digest,
                application:installed,priorCodeID:staged.candidate.bundle.codeID,device:staged.prior.bundle.device,inode:staged.prior.bundle.inode)))
            XCTAssertFalse(staged.matchesHostBinding(HostInstallBinding.fixture(transaction:tx,releaseDigest:digest,
                application:installed,priorCodeID:staged.prior.bundle.codeID,device:staged.prior.bundle.device,inode:staged.candidate.bundle.inode)))
        }
    }

    func testFixtureTransactionCannotReachAuthenticatedSwapOrAnchor() throws {
        try withPrepared { staged,installed,current,_,now in
            final class UnusedBackend:AnchorBackend {
                func read()throws->Data?{XCTFail("unbound request reached protected anchor");return nil}
                func replace(expected:Data?,with value:Data)throws{XCTFail("unbound request changed protected anchor")}
            }
            let root=Curve25519.Signing.PrivateKey()
            let authority=try RootKeyAuthority(product:staged.verifiedRelease.manifest.product,
                rootPublicKey:root.publicKey.rawRepresentation,minimumEpoch:1,minimumSequence:1)
            let anchor=ProtectedAnchorCoordinator(directory:installed.deletingLastPathComponent().appendingPathComponent("unused"),
                authority:authority,backend:UnusedBackend(),policy:{_,_,_ in
                    XCTFail("unbound request reached policy");throw UpdateError.invalidConfiguration
                })
            let op=try RootlessInstallTransaction.prepare(staged,minimumLaunchableBuild:1)
            XCTAssertEqual(op.swapAuthenticated(anchor:anchor,now:{now},hostExitTimeoutMilliseconds:100),.needsRecovery)
            XCTAssertEqual(try NotarizedApplicationVerifier.verify(at:installed,policy:current),staged.prior)
        }
    }

    func testHelperIndependentlyVerifiesRawSignedGrantManifestAndAsset() throws {
        try withPrepared(independentHelper:true) { staged,_,_,_,now in
            try staged.revalidate(now:now)
        }
    }

}
private extension UpdateError { static var invalidArchiveForTest:Self{.invalidManifest} }
