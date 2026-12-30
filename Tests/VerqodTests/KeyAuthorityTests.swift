import XCTest
import CryptoKit
import Security
@testable import Verqod

final class KeyAuthorityTests: XCTestCase {
    private let root = Curve25519.Signing.PrivateKey()
    private let old = Curve25519.Signing.PrivateKey()
    private let new = Curve25519.Signing.PrivateKey()
    private let now: Int64 = 1_800_000_000
    private func authority() throws -> RootKeyAuthority {
        try RootKeyAuthority(product: "test.example.app", rootPublicKey: root.publicKey.rawRepresentation, minimumEpoch: 1, minimumSequence: 10)
    }
    private func authorization(_ key: Curve25519.Signing.PrivateKey, epoch: UInt64 = 1,
        lower: UInt64 = 10, upper: UInt64 = 99, expiry: Int64? = nil, product: String = "test.example.app",
        signingRoot: Curve25519.Signing.PrivateKey? = nil, rawSignature: Bool = false, issued: Int64? = nil) throws -> Data {
        let a = KeyAuthorization(schema: 1, product: product, channel: "stable", epoch: epoch,
            onlinePublicKey: key.publicKey.rawRepresentation, minimumSequence: lower, maximumSequence: upper,
            issuedAt: issued ?? now-60, expiresAt: expiry ?? now+3600)
        let bytes = try a.canonicalBytes()
        let signer = signingRoot ?? root
        let sig = try signer.signature(for: rawSignature ? bytes : KeyAuthorization.signingBytes(bytes))
        return try SignedEnvelope(keyID: sha256Hex(signer.publicKey.rawRepresentation), payload: bytes, signature: sig).canonicalBytes()
    }
    private func manifest(_ key: Curve25519.Signing.PrivateKey, sequence: UInt64, expires: Int64? = nil, issued: Int64? = nil) throws -> Data {
        let m = ReleaseManifest(product: "test.example.app", channel: "stable", version: "0.6.0", build: 6,
            sequence: sequence, issuedAt: issued ?? now-30, expiresAt: expires ?? now+1800, minimumOS: "14.0.0",
            assetURL: "https://github.com/example/product/releases/download/v0.6.0/Example-0.6.0.aar",
            assetSize: 10, sha256: String(repeating: "a", count: 64))
        let bytes = try m.canonicalBytes()
        return try SignedEnvelope(keyID: sha256Hex(key.publicKey.rawRepresentation), payload: bytes,
            signature: key.signature(for: ReleaseManifest.signingBytes(bytes))).canonicalBytes()
    }
    private func policy(_ key: Data, _ floor: UInt64, _ checkpoint: CheckpointState) throws -> UpdatePolicy {
        try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
            publicKey: key, installedVersion: "0.5.0", installedBuild: 5,
            runningOS: "14.4.0", releaseBase: "https://github.com/example/product/releases/download/",
            assetPrefix: "Example-", minimumSequence: floor, checkpoint: checkpoint)
    }
    func testRenewedMetadataHigherSequenceSameAssetAfterDayThirty() throws {
        let grant=try authorization(old,expiry:now+60*86400)
        let first=try manifest(old,sequence:15,expires:now+29*86400)
        let original=try authority().verify(envelope:grant,now:now,previous:nil)
        guard case .available(let initial)=try original.verifyRelease(envelope:first,now:now,checkpoint:.firstUse,policy:policy)
            else{return XCTFail("missing initial release")}
        let day31=now+31*86400
        let proof=try authority().verify(envelope:grant,now:day31,previous:nil)
        XCTAssertThrowsError(try proof.verifyRelease(envelope:first,now:day31,checkpoint:.loaded(initial.checkpoint),policy:policy))
        let renewed=try manifest(old,sequence:16,expires:day31+86400,issued:day31-30)
        guard case .available(let refreshed)=try proof.verifyRelease(envelope:renewed,now:day31,checkpoint:.loaded(initial.checkpoint),policy:policy)
            else{return XCTFail("reissued metadata should remain installable")}
        XCTAssertEqual(refreshed.manifest.assetURL,initial.manifest.assetURL)
        XCTAssertEqual(refreshed.manifest.sha256,initial.manifest.sha256)
        XCTAssertEqual(refreshed.manifest.build,initial.manifest.build)
        XCTAssertThrowsError(try proof.verifyRelease(envelope:first,now:day31,checkpoint:.loaded(refreshed.checkpoint),policy:policy))
    }

    func testProtectedFirstProvisioningInterruptedBeforeAndAfterCAS() throws {
        let parent=FileManager.default.temporaryDirectory.appendingPathComponent("bootstrap-"+UUID().uuidString).resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at:parent,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:parent)}
        let dir=parent.appendingPathComponent("Anchor"),backend=FixtureAnchorBackend()
        let c=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:backend,policy:policy)
        let fresh=try authorization(old)
        XCTAssertThrowsError(try c.provisionProtectedFirst(authorization:authorization(old,expiry:now),now:now))
        XCTAssertFalse(FileManager.default.fileExists(atPath:dir.path))
        backend.failNextWrite=true
        XCTAssertThrowsError(try c.provisionProtectedFirst(authorization:fresh,now:now))
        XCTAssertNil(backend.data)
        XCTAssertEqual(c.status(),.unprovisioned)
        XCTAssertFalse(FileManager.default.fileExists(atPath:dir.path))
        backend.commitThenFail=true
        XCTAssertThrowsError(try c.provisionProtectedFirst(authorization:fresh,now:now))
        let committed=try XCTUnwrap(backend.data)
        XCTAssertEqual(c.status(),.repairRequired)
        XCTAssertFalse(FileManager.default.fileExists(atPath:dir.path))
        XCTAssertThrowsError(try c.provisionProtectedFirst(authorization:fresh,now:now))
        // An exact historically authorized grant may be expired when the
        // user resumes evidence repair. It still confers no install permission.
        let later=now+7200
        try c.resumeProvisioning(authorization:fresh,now:later)
        XCTAssertEqual(c.status(),.ready)
        XCTAssertEqual(backend.data,committed)
        XCTAssertThrowsError(try c.check(authorization:fresh,manifest:manifest(old,sequence:15),now:later))
        backend.data=nil
        XCTAssertEqual(c.status(),.unprovisioned,"copied from another Mac")
        XCTAssertThrowsError(try c.provisionProtectedFirst(authorization:fresh,now:now))
    }

    /// Migration Assistant copies the folder but not the Keychain item.
    func testSetupOnANewMacNeverGoesBelowTheCopiedEvidence() throws {
        try withRotatingStore {dir,_ in
            let first=FixtureAnchorBackend(),grant=try authorization(old)
            let original=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:first,policy:policy)
            try original.provision(authorization:grant,now:now)
            _=try original.check(authorization:grant,manifest:manifest(old,sequence:20),now:now)
            let evidence=try Data(contentsOf:dir.appendingPathComponent("checkpoint.json"))

            let backend=FixtureAnchorBackend()
            let c=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:backend,policy:policy)
            XCTAssertEqual(c.status(),.unprovisioned)
            // Older feeds, another root, another epoch 1, expired or future evidence.
            for (a,m) in [(grant,try manifest(old,sequence:19)),(grant,try manifest(old,sequence:20,issued:now-31)),
                          (try authorization(old,signingRoot:new),try manifest(old,sequence:21)),(try authorization(new),try manifest(new,sequence:30)),
                          (try authorization(new,epoch:2,lower:50,upper:120),try manifest(new,sequence:60)),(grant,try manifest(new,sequence:21)),
                          (grant,Data([0]))] {
                XCTAssertThrowsError(try c.provisionAfterMigration(authorization:a,manifest:m,now:now))
            }
            XCTAssertThrowsError(try c.provisionAfterMigration(authorization:grant,manifest:manifest(old,sequence:21),now:now+7200))
            XCTAssertThrowsError(try c.provisionAfterMigration(authorization:grant,manifest:manifest(old,sequence:21),now:now-86400))
            XCTAssertNil(backend.data)
            XCTAssertEqual(try Data(contentsOf:dir.appendingPathComponent("checkpoint.json")),evidence)

            // Stopped right after the protected write: explicit repair, never a second setup.
            backend.commitThenFail=true
            XCTAssertThrowsError(try c.provisionAfterMigration(authorization:grant,manifest:manifest(old,sequence:22),now:now))
            XCTAssertEqual(c.status(),.repairRequired)
            XCTAssertThrowsError(try c.provisionAfterMigration(authorization:grant,manifest:manifest(old,sequence:22),now:now))
            _=try c.repairEvidence(authorization:grant,manifest:manifest(old,sequence:22),now:now)
            XCTAssertEqual(c.status(),.ready)
            XCTAssertThrowsError(try c.check(authorization:grant,manifest:manifest(old,sequence:21),now:now))

            // Evidence that nobody signed gives an ordinary first setup, as an empty folder does.
            for damaged in [Data("{}".utf8),nil] as [Data?] {
                try? FileManager.default.removeItem(at:dir.appendingPathComponent("checkpoint.json"))
                if let damaged {
                    try damaged.write(to:dir.appendingPathComponent("checkpoint.json"))
                    try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:dir.appendingPathComponent("checkpoint.json").path)
                }
                let next=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:FixtureAnchorBackend(),policy:policy)
                XCTAssertThrowsError(try next.provisionAfterMigration(authorization:grant,manifest:manifest(new,sequence:20),now:now))
                try next.provisionAfterMigration(authorization:grant,manifest:manifest(old,sequence:20),now:now)
                XCTAssertEqual(next.status(),.ready)
                try? FileManager.default.removeItem(at:dir.appendingPathComponent("checkpoint.json"))
            }

            // The same or a newer release, also under a newer authorization.
            for (a,m) in [(grant,try manifest(old,sequence:20)),(grant,try manifest(old,sequence:25)),
                          (try authorization(new,epoch:2,lower:100,upper:199),try manifest(new,sequence:100))] {
                try evidence.write(to:dir.appendingPathComponent("checkpoint.json"))
                try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:dir.appendingPathComponent("checkpoint.json").path)
                let empty=FixtureAnchorBackend()
                let next=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:empty,policy:policy)
                try next.provisionAfterMigration(authorization:a,manifest:m,now:now)
                XCTAssertEqual(next.status(),.ready)
                _=try next.check(authorization:a,manifest:m,now:now)
            }
        }
    }

    func testManualRecoveryRequiresExactCurrentManifestAndPreservesProtectedState() throws {
        try withRotatingStore {dir,_ in
            let backend=FixtureAnchorBackend()
            let c=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:backend,policy:policy)
            let auth=try authorization(old),accepted=try manifest(old,sequence:15)
            try c.provision(authorization:auth,now:now)
            _=try c.check(authorization:auth,manifest:accepted,now:now)
            let prior=backend.data
            let installed=try ApplicationBundlePolicy(teamID:"ABCDEFGHIJ",bundleID:"test.example.app",version:"0.6.0",build:6,executable:"Host",entitlements:[:])
            try c.confirmManualRecovery(authorization:auth,manifest:accepted,installed:installed,minimumLaunchableBuild:5,now:now)
            XCTAssertEqual(backend.data,prior)
            XCTAssertThrowsError(try c.confirmManualRecovery(authorization:auth,manifest:manifest(old,sequence:14),installed:installed,minimumLaunchableBuild:5,now:now))
            XCTAssertThrowsError(try c.confirmManualRecovery(authorization:auth,manifest:accepted,installed:installed,minimumLaunchableBuild:7,now:now))
            let wrong=try ApplicationBundlePolicy(teamID:"ABCDEFGHIJ",bundleID:"test.example.app",version:"0.5.0",build:5,executable:"Host",entitlements:[:])
            XCTAssertThrowsError(try c.confirmManualRecovery(authorization:auth,manifest:accepted,installed:wrong,minimumLaunchableBuild:5,now:now))
            XCTAssertEqual(backend.data,prior)
            backend.data=nil
            XCTAssertThrowsError(try c.confirmManualRecovery(authorization:auth,manifest:accepted,installed:installed,minimumLaunchableBuild:5,now:now))
        }
    }

    func testPendingCheckpointAllowsBothReadOnlyMarkerRecoveryPathsWithoutSkippingFloor() throws {
        // Both authenticated helper control operations use this same
        // read-only coordinator routine after their distinct transcript
        // and marker bindings have been verified.
        for operation in [VerqodCheckpointOperation.confirmManualRecovery,.confirmMalformedMarkerRecovery] {
            try withRotatingStore {dir,_ in
                let backend=FixtureAnchorBackend()
                let c=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:backend,policy:policy)
                let auth=try authorization(old),accepted=try manifest(old,sequence:15),pending=try manifest(old,sequence:16)
                try c.provision(authorization:auth,now:now)
                _=try c.check(authorization:auth,manifest:accepted,now:now)
                let prior=try XCTUnwrap(backend.data)
                backend.failNextWrite=true
                XCTAssertThrowsError(try c.check(authorization:auth,manifest:pending,now:now))
                XCTAssertEqual(backend.data,prior)
                XCTAssertEqual(c.status(),.ready)
                let disk=dir.appendingPathComponent("checkpoint.json")
                let pendingBytes=try Data(contentsOf:disk)
                let installed=try ApplicationBundlePolicy(teamID:"ABCDEFGHIJ",bundleID:"test.example.app",version:"0.6.0",build:6,executable:"Host",entitlements:[:])
                // Older metadata cannot bypass the exact signed pending floor.
                XCTAssertThrowsError(try c.confirmManualRecovery(authorization:auth,manifest:accepted,installed:installed,minimumLaunchableBuild:5,now:now),operation.rawValue)
                try c.confirmManualRecovery(authorization:auth,manifest:pending,installed:installed,minimumLaunchableBuild:5,now:now)
                XCTAssertEqual(backend.data,prior,operation.rawValue)
                XCTAssertEqual(try Data(contentsOf:disk),pendingBytes)
                // Only a subsequent ordinary check performs the real CAS.
                guard case .available(let result)=try c.check(authorization:auth,manifest:pending,now:now)
                    else{return XCTFail("pending signed evidence must promote normally")}
                XCTAssertEqual(result.checkpoint.sequence,16)
                XCTAssertNotEqual(backend.data,prior)
                XCTAssertThrowsError(try c.check(authorization:auth,manifest:accepted,now:now))
            }
        }
    }

    func testManualRecoveryRejectsFuturePendingCheckpointWithoutMutation() throws {
        try withRotatingStore {dir,_ in
            let backend=FixtureAnchorBackend()
            let c=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:backend,policy:policy)
            let auth=try authorization(old)
            try c.provision(authorization:auth,now:now)
            let prior=backend.data
            let future=try manifest(old,sequence:15,issued:now+1200)
            backend.failNextWrite=true
            XCTAssertThrowsError(try c.check(authorization:auth,manifest:future,now:now+1200))
            let installed=try ApplicationBundlePolicy(teamID:"ABCDEFGHIJ",bundleID:"test.example.app",version:"0.6.0",build:6,executable:"Host",entitlements:[:])
            XCTAssertThrowsError(try c.confirmManualRecovery(authorization:auth,manifest:future,installed:installed,minimumLaunchableBuild:5,now:now))
            XCTAssertEqual(backend.data,prior)
        }
        try withRotatingStore {dir,_ in
            let backend=FixtureAnchorBackend()
            let c=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:backend,policy:policy)
            let auth=try authorization(old)
            try c.provision(authorization:auth,now:now)
            let prior=backend.data
            let pending=try manifest(old,sequence:15,issued:now+300)
            backend.failNextWrite=true
            XCTAssertThrowsError(try c.check(authorization:auth,manifest:pending,now:now))
            let installed=try ApplicationBundlePolicy(teamID:"ABCDEFGHIJ",bundleID:"test.example.app",version:"0.6.0",build:6,executable:"Host",entitlements:[:])
            try c.confirmManualRecovery(authorization:auth,manifest:pending,installed:installed,minimumLaunchableBuild:5,now:now)
            // Effective time can be at the allowed skew boundary. A new
            // signed response cannot compound it by another 300 seconds.
            let compounded=try manifest(old,sequence:16,issued:now+600)
            XCTAssertThrowsError(try c.confirmManualRecovery(authorization:auth,manifest:compounded,installed:installed,minimumLaunchableBuild:5,now:now))
            XCTAssertEqual(backend.data,prior)
        }
    }

    func testMissingEvidenceRepairCanAdvanceValidHigherEpochWithoutReset() throws {
        try withRotatingStore {dir,_ in
            let backend=FixtureAnchorBackend()
            let c=ProtectedAnchorCoordinator(directory:dir,authority:try authority(),backend:backend,policy:policy)
            let auth=try authorization(old),accepted=try manifest(old,sequence:15)
            try c.provision(authorization:auth,now:now)
            _=try c.check(authorization:auth,manifest:accepted,now:now)
            let prior=try XCTUnwrap(backend.data)
            try FileManager.default.removeItem(at:dir.appendingPathComponent("checkpoint.json"))
            XCTAssertEqual(c.status(),.repairRequired)
            let rotation=try authorization(new,epoch:2,lower:100,upper:199)
            let next=try manifest(new,sequence:105)
            guard case .available(let result)=try c.repairEvidence(authorization:rotation,manifest:next,now:now)
                else{return XCTFail("valid higher-epoch repair should succeed")}
            XCTAssertEqual(result.checkpoint.sequence,105)
            let repaired=try ProtectedAnchorSnapshot.load(XCTUnwrap(backend.data))
            XCTAssertEqual(repaired.epoch,2)
            XCTAssertEqual(repaired.sequence,105)
            XCTAssertNotEqual(backend.data,prior)
            XCTAssertThrowsError(try c.check(authorization:auth,manifest:accepted,now:now))
        }
    }

    func testIndependentMetadataOriginRejectsUnpinnedOrRedirectedEndpoint() throws {
        let host=try ApplicationBundlePolicy(teamID:"ABCDEFGHIJ",bundleID:"test.example.app",version:"0.5.0",build:5,executable:"Host",entitlements:[:])
        func config(_ origin:String,_ auth:String,_ manifest:String)throws->VerqodConfiguration {
            try VerqodConfiguration(hostPolicy:host,officialBuild:true,rootPublicKey:root.publicKey.rawRepresentation,
                minimumEpoch:1,minimumSequence:10,minimumLaunchableBuild:5,runningOS:"14.4.0",
                releaseBase:"https://github.com/example/product/releases/download/",assetPrefix:"Example-",maximumAssetBytes:1024,
                authorizationEndpoint:auth,manifestEndpoint:manifest,manualReleaseURL:"https://github.com/example/product/releases",
                redirectHosts:["release-assets.githubusercontent.com"],helperName:"Helper.app",helperExecutable:"Helper",helperIdentifier:"test.example.app.helper",metadataOrigin:origin)
        }
        let good=try config("https://metadata.example","https://metadata.example/auth.json","https://metadata.example/manifest.json")
        XCTAssertTrue(good.authorizationSpec.redirectHosts.isEmpty)
        XCTAssertTrue(good.manifestSpec.redirectHosts.isEmpty)
        XCTAssertThrowsError(try config("https://metadata.example","https://evil.example/auth.json","https://metadata.example/manifest.json"))
        XCTAssertThrowsError(try config("https://metadata.example/path","https://metadata.example/auth.json","https://metadata.example/manifest.json"))
        XCTAssertThrowsError(try config("https://github.com","https://github.com/auth.json","https://github.com/manifest.json"))
    }

    func testAuthenticDelegationAndRotationRejectOldKey() throws {
        let a = try authority()
        let first = try a.verify(envelope: authorization(old), now: now, previous: nil)
        guard case .available = try first.verifyRelease(envelope: manifest(old, sequence: 15), now: now, checkpoint: .firstUse, policy: policy) else { return XCTFail("missing authentic release") }
        let rotated = try a.verify(envelope: authorization(new, epoch: 2, lower: 100, upper: 199), now: now, previous: first.checkpoint)
        XCTAssertThrowsError(try rotated.verifyRelease(envelope: manifest(old, sequence: 101), now: now, checkpoint: .firstUse, policy: policy))
        guard case .available = try rotated.verifyRelease(envelope: manifest(new, sequence: 101), now: now, checkpoint: .firstUse, policy: policy) else { return XCTFail("missing rotated release") }
        XCTAssertThrowsError(try a.verify(envelope: authorization(old), now: now, previous: rotated.checkpoint))
    }
    func testWrongRootAndRawSignatureRejected() throws {
        let a = try authority()
        XCTAssertThrowsError(try a.verify(envelope: authorization(old, signingRoot: new), now: now, previous: nil))
        XCTAssertThrowsError(try a.verify(envelope: authorization(old, rawSignature: true), now: now, previous: nil))
        XCTAssertThrowsError(try a.verify(envelope: authorization(root), now: now, previous: nil))
    }
    func testScopeClockAndBounds() throws {
        let a = try authority()
        for bytes in [try authorization(old, epoch: 0), try authorization(old, lower: 9),
            try authorization(old, upper: 1010), try authorization(old, expiry: now),
            try authorization(old, expiry: now+91*86400), try authorization(old, product: "other.app")] {
            XCTAssertThrowsError(try a.verify(envelope: bytes, now: now, previous: nil))
        }
    }
    func testEqualEpochConflictAndOverlappingRangeRejected() throws {
        let a = try authority()
        let bytes = try authorization(old)
        let first = try a.verify(envelope: bytes, now: now, previous: nil)
        _ = try a.verify(envelope: bytes, now: now, previous: first.checkpoint)
        XCTAssertThrowsError(try a.verify(envelope: authorization(new), now: now, previous: first.checkpoint))
        XCTAssertThrowsError(try a.verify(envelope: authorization(new, epoch: 2, lower: 99, upper: 199), now: now, previous: first.checkpoint))
    }
    func testCompromisedOnlineKeyCannotExceedWindowOrExpiry() throws {
        let proof = try authority().verify(envelope: authorization(old), now: now, previous: nil)
        for bytes in [try manifest(old, sequence: 9), try manifest(old, sequence: 100), try manifest(old, sequence: 15, expires: now+3601)] {
            XCTAssertThrowsError(try proof.verifyRelease(envelope: bytes, now: now, checkpoint: .firstUse, policy: policy))
        }
    }
    private func withRotatingStore(_ body: (URL, RotatingReleaseVerifier) throws -> Void) throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("rotating-checkpoint-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: url) }
        try body(url, rotating(url))
    }
    private func rotating(_ url: URL) throws -> RotatingReleaseVerifier {
        RotatingReleaseVerifier(directory: url, authority: try authority(), policy: policy)
    }
    func testDurableRotationRetiresOldSignerEvenAfterRestart() throws {
        try withRotatingStore { url, v in
            let a = try authorization(old)
            let b = try authorization(new, epoch: 2, lower: 100, upper: 199)
            try v.provision(authorization: a, now: now)
            guard case .available(let prior) = try v.check(authorization: a, manifest: manifest(old, sequence: 15), now: now) else { return XCTFail("missing first release") }
            // A valid new root authorization must retire older online keys
            // even when the new online response is missing/invalid.
            XCTAssertThrowsError(try v.check(authorization: b, manifest: Data(), now: now))
            let restarted = try rotating(url)
            XCTAssertThrowsError(try restarted.check(authorization: a, manifest: manifest(old, sequence: 16), now: now))
            XCTAssertThrowsError(try restarted.withCurrent(prior, now: now) { XCTFail("retired release entered install gate") })
            guard case .available(let current) = try restarted.check(authorization: b, manifest: manifest(new, sequence: 105), now: now) else { return XCTFail("missing rotated release") }
            try restarted.withCurrent(current, now: now) {}
            XCTAssertThrowsError(try rotating(url).check(authorization: b, manifest: manifest(new, sequence: 104), now: now))
        }
    }
    func testRotatingStoreDoesNotImplicitlyInitializeOrReset() throws {
        try withRotatingStore { url, v in
            let a = try authorization(old)
            XCTAssertThrowsError(try v.check(authorization: a, manifest: manifest(old, sequence: 15), now: now))
            try v.provision(authorization: a, now: now)
            try FileManager.default.removeItem(at: url.appendingPathComponent("checkpoint.json"))
            XCTAssertThrowsError(try v.check(authorization: a, manifest: manifest(old, sequence: 15), now: now))
            XCTAssertThrowsError(try v.provision(authorization: a, now: now))
        }
    }
    func testNewBuildFloorCanRotateExistingOlderState() throws {
        try withRotatingStore { url, v in
            let a = try authorization(old)
            let b = try authorization(new, epoch: 2, lower: 100, upper: 199)
            try v.provision(authorization: a, now: now)
            _ = try v.check(authorization: a, manifest: manifest(old, sequence: 15), now: now)
            let newer = RotatingReleaseVerifier(directory: url,
                authority: try RootKeyAuthority(product: "test.example.app", rootPublicKey: root.publicKey.rawRepresentation, minimumEpoch: 2, minimumSequence: 100), policy: policy)
            XCTAssertThrowsError(try newer.check(authorization: a, manifest: manifest(old, sequence: 16), now: now))
            guard case .available = try newer.check(authorization: b, manifest: manifest(new, sequence: 105), now: now) else { return XCTFail("new build must rotate old state") }
        }
    }
    private func evidence(_ a: Data, _ m: Data?) -> SignedAnchorEvidence { SignedAnchorEvidence(authorizationEnvelope: a, manifestEnvelope: m) }
    private func snapshot(_ a: Data, _ m: Data?) throws -> ProtectedAnchorSnapshot {
        try AnchorReconciler.verify(evidence: evidence(a, m), authority: authority(), policy: policy)
    }
    func testCheckpointControlDigestBindsExactOperationAndSignedEnvelopes() throws {
        let authorization=try authorization(old),manifest=try manifest(old,sequence:15)
        let first=CheckpointControlBinding.digest(operation:.provision,authorization:authorization,manifest:manifest)
        XCTAssertEqual(first.count,32)
        XCTAssertNotEqual(first,CheckpointControlBinding.digest(operation:.repairEvidence,authorization:authorization,manifest:manifest))
        XCTAssertNotEqual(first,CheckpointControlBinding.digest(operation:.provision,authorization:authorization+Data([0]),manifest:manifest))
        XCTAssertNotEqual(first,CheckpointControlBinding.digest(operation:.provision,authorization:authorization,manifest:manifest+Data([0])))
        let malformed=CheckpointControlBinding.digest(operation:.confirmMalformedMarkerRecovery,authorization:authorization,manifest:manifest,markerDigest:Data(repeating:0xA5,count:32))
        XCTAssertNotEqual(malformed,CheckpointControlBinding.digest(operation:.confirmMalformedMarkerRecovery,authorization:authorization,manifest:manifest,markerDigest:Data(repeating:0xA6,count:32)))
        XCTAssertNotEqual(malformed,CheckpointControlBinding.digest(operation:.confirmManualRecovery,authorization:authorization,manifest:manifest))

    }

    func testDefaultCheckpointParentCreationIsPrivateAndRefusesSymlinks() throws {
        let root=FileManager.default.temporaryDirectory.appendingPathComponent("control-parent-"+UUID().uuidString).resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at:root,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:root)}
        let anchor=root.appendingPathComponent("Verqod/test.example.app/Anchor")
        try PrivateCheckpointParent.prepare(anchorDirectory:anchor,supportRoot:root,product:"test.example.app")
        XCTAssertFalse(FileManager.default.fileExists(atPath:anchor.path))
        for dir in [anchor.deletingLastPathComponent(),anchor.deletingLastPathComponent().deletingLastPathComponent()] {
            let mode=try FileManager.default.attributesOfItem(atPath:dir.path)[.posixPermissions] as? NSNumber
            XCTAssertEqual(mode?.intValue,0o700)
        }
        let another=root.appendingPathComponent("Verqod/other.example.app")
        try FileManager.default.createSymbolicLink(at:another,withDestinationURL:root)
        XCTAssertThrowsError(try PrivateCheckpointParent.prepare(anchorDirectory:another.appendingPathComponent("Anchor"),supportRoot:root,product:"other.example.app"))
        XCTAssertFalse(FileManager.default.fileExists(atPath:root.appendingPathComponent("Anchor").path))
    }

    func testCheckpointStatusDistinguishesUnprovisionedMissingProtectedAndMissingEvidence() throws {
        let root=FileManager.default.temporaryDirectory.appendingPathComponent("anchor-status-fixture-"+UUID().uuidString)
        try FileManager.default.createDirectory(at:root,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:root)}
        let directory=root.appendingPathComponent("anchor"),backend=FixtureAnchorBackend()
        let coordinator=ProtectedAnchorCoordinator(directory:directory,authority:try authority(),backend:backend,policy:policy)
        XCTAssertEqual(coordinator.status(),.unprovisioned)
        XCTAssertFalse(FileManager.default.fileExists(atPath:directory.path))
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        XCTAssertEqual(coordinator.status(),.unprovisioned,"nothing in it that could be protected")
        try coordinator.provision(authorization:authorization(old),now:now)
        XCTAssertEqual(coordinator.status(),.ready)
        let protected=backend.data
        backend.data=nil
        XCTAssertEqual(coordinator.status(),.unprovisioned,"signed evidence from another Mac")
        let file=directory.appendingPathComponent("checkpoint.json"),evidence=try Data(contentsOf:file)
        try Data("{}".utf8).write(to:file);try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:file.path)
        XCTAssertEqual(coordinator.status(),.unprovisioned,"evidence that nobody signed says nothing")
        try evidence.write(to:file);try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:file.path)
        backend.data=protected
        try FileManager.default.removeItem(at:directory.appendingPathComponent("checkpoint.json"))
        XCTAssertEqual(coordinator.status(),.repairRequired)
        backend.failRead=true
        XCTAssertEqual(coordinator.status(),.unavailable)
    }

    func testProtectedAnchorDoesNotAutoInitializeOrRepairMissingState() throws {
        let a = try authorization(old)
        let m = try manifest(old, sequence: 15)
        let stored = try snapshot(a, m).bytes()
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: nil, evidence: nil, authority: authority(), policy: policy), .unprovisioned)
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: nil, evidence: evidence(a, m), authority: authority(), policy: policy), .blocked)
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: nil, authority: authority(), policy: policy), .blocked)
    }
    func testProtectedAnchorRejectsRollbackAndOnlyPromotesSignedEvidence() throws {
        let a = try authorization(old)
        let m = try manifest(old, sequence: 15)
        let stored = try snapshot(a, m).bytes()
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(a, m), authority: authority(), policy: policy), .ready)
        let lower = try manifest(old, sequence: 14)
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(a, lower), authority: authority(), policy: policy), .blocked)
        let higher = try manifest(old, sequence: 16)
        let expected = try snapshot(a, higher).bytes()
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(a, higher), authority: authority(), policy: policy), .promote(expected))
        let tampered = higher + Data([10])
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(a, tampered), authority: authority(), policy: policy), .blocked)
    }
    func testProtectedAnchorRetiresPriorAuthorizationAndRejectsEqualConflict() throws {
        let a = try authorization(old)
        let m = try manifest(old, sequence: 15)
        let stored = try snapshot(a, m).bytes()
        let conflicting = try manifest(old, sequence: 15, expires: now+1700)
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(a, conflicting), authority: authority(), policy: policy), .blocked)
        let rotated = try authorization(new, epoch: 2, lower: 100, upper: 199, issued: now-20)
        let expected = try snapshot(rotated, nil).bytes()
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(rotated, nil), authority: authority(), policy: policy), .promote(expected))
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: expected, evidence: evidence(a, m), authority: authority(), policy: policy), .blocked)
        let newManifest = try manifest(new, sequence: 100, issued: now-10)
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: expected, evidence: evidence(rotated, newManifest), authority: authority(), policy: policy), .promote(try snapshot(rotated, newManifest).bytes()))
    }
    func testPreSignedRootRotationCannotBeBlockedByOldOnlineIssueTime() throws {
        let a = try authorization(old)
        let m = try manifest(old, sequence: 15, issued: now-1)
        let stored = try snapshot(a, m).bytes()
        let preSigned = try authorization(new, epoch: 2, lower: 100, upper: 199, issued: now-20)
        guard case .promote(let after) = try AnchorReconciler.reconcile(protected: stored, evidence: evidence(preSigned, nil), authority: authority(), policy: policy) else { return XCTFail("old key must not block root revocation") }
        let decoded = try JSONDecoder().decode(ProtectedAnchorSnapshot.self, from: after)
        XCTAssertEqual(decoded.epoch, 2)
        XCTAssertEqual(decoded.timeFloor, now-1)
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: after, evidence: evidence(preSigned, nil), authority: authority(), policy: policy), .ready)
    }
    func testHistoricalAnchorProofDoesNotDependOnCurrentDistributionURL() throws {
        let a = try authorization(old)
        let m = try manifest(old, sequence: 15)
        let stored = try snapshot(a, m).bytes()
        func changedPolicy(_ key: Data, _ floor: UInt64, _ checkpoint: CheckpointState) throws -> UpdatePolicy {
            try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
                publicKey: key, installedVersion: "0.5.0", installedBuild: 5, runningOS: "14.4.0",
                releaseBase: "https://new.example/updates/", assetPrefix: "New-", minimumSequence: floor, checkpoint: checkpoint)
        }
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(a,m), authority: authority(), policy: changedPolicy), .ready)
    }
    func testProtectedAnchorBlocksNoncanonicalRecordAndOverlap() throws {
        let a = try authorization(old)
        let m = try manifest(old, sequence: 15)
        let stored = try snapshot(a, m).bytes()
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored + Data([10]), evidence: evidence(a, m), authority: authority(), policy: policy), .blocked)
        let overlapping = try authorization(new, epoch: 2, lower: 99, upper: 199)
        XCTAssertEqual(try AnchorReconciler.reconcile(protected: stored, evidence: evidence(overlapping, nil), authority: authority(), policy: policy), .blocked)
    }
    func testAnchorWriteFailureCannotReturnAvailabilityAndRecoversVerifiedEvidence() throws {
        try withRotatingStore { url, _ in
            let fake = FixtureAnchorBackend()
            let coordinator = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: fake, policy: policy)
            let a = try authorization(old)
            try coordinator.provision(authorization: a, now: now)
            fake.failNextWrite = true
            let m = try manifest(old, sequence: 15)
            XCTAssertThrowsError(try coordinator.check(authorization: a, manifest: m, now: now))
            let reopened = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: fake, policy: policy)
            guard case .available(let release) = try reopened.check(authorization: a, manifest: m, now: now) else { return XCTFail("authenticated evidence should recover") }
            XCTAssertEqual(release.checkpoint.sequence, 15)
            try reopened.withCurrent(release, now: now) {}
            XCTAssertThrowsError(try reopened.check(authorization: a, manifest: manifest(old, sequence: 14), now: now))
        }
    }
    func testAnchorCorruptionAndReadErrorDoNotReset() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let coordinator = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            try coordinator.provision(authorization: a, now: now)
            backend.failRead = true
            XCTAssertThrowsError(try coordinator.check(authorization: a, manifest: manifest(old, sequence: 15), now: now))
            backend.failRead = false
            backend.data = Data([0])
            XCTAssertThrowsError(try coordinator.check(authorization: a, manifest: manifest(old, sequence: 15), now: now))
            XCTAssertThrowsError(try coordinator.provision(authorization: a, now: now))
        }
    }
    func testFutureDatedInterruptedEvidenceDoesNotAdvanceProtectedState() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            try c.provision(authorization: a, now: now)
            let initial = backend.data
            backend.failNextWrite = true
            let future = try manifest(old, sequence: 15, issued: now+1200)
            XCTAssertThrowsError(try c.check(authorization: a, manifest: future, now: now+1200))
            XCTAssertEqual(backend.data, initial)
            XCTAssertThrowsError(try c.check(authorization: a, manifest: manifest(old, sequence: 15), now: now))
            XCTAssertEqual(backend.data, initial, "future evidence must not be promoted")
        }
    }
    func testTwoSignedClockSkewsCannotCompound() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            try c.provision(authorization: a, now: now)
            _ = try c.check(authorization: a, manifest: manifest(old, sequence: 15, issued: now+300), now: now)
            let saved = backend.data
            XCTAssertThrowsError(try c.check(authorization: a, manifest: manifest(old, sequence: 16, issued: now+600), now: now))
            XCTAssertEqual(backend.data, saved)
        }
    }
    func testAnchorRotationPersistsBeforeUntrustedManifestAndInvalidatesOldCandidate() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let coordinator = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            try coordinator.provision(authorization: a, now: now)
            guard case .available(let prior) = try coordinator.check(authorization: a, manifest: manifest(old, sequence: 15), now: now) else { return XCTFail("prior missing") }
            let b = try authorization(new, epoch: 2, lower: 100, upper: 199, issued: now-20)
            XCTAssertThrowsError(try coordinator.check(authorization: b, manifest: Data(), now: now))
            XCTAssertThrowsError(try coordinator.withCurrent(prior, now: now) { XCTFail("retired candidate admitted") })
            XCTAssertThrowsError(try coordinator.check(authorization: a, manifest: manifest(old, sequence: 16), now: now))
            guard case .available = try coordinator.check(authorization: b, manifest: manifest(new, sequence: 100, issued: now-10), now: now) else { return XCTFail("rotated missing") }
        }
    }
    func testExplicitRepairCanRestoreMissingDirectoryOrLockOnlyWithIntactProtectedAnchor() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old), m = try manifest(old, sequence: 15)
            try c.provision(authorization: a, now: now)
            _ = try c.check(authorization: a, manifest: m, now: now)
            let saved = backend.data
            try FileManager.default.removeItem(at: url.appendingPathComponent("checkpoint.lock"))
            try FileManager.default.removeItem(at: url.appendingPathComponent("checkpoint.json"))
            XCTAssertThrowsError(try c.check(authorization: a, manifest: m, now: now))
            _ = try c.repairEvidence(authorization: a, manifest: m, now: now)
            XCTAssertEqual(backend.data, saved)
            try FileManager.default.removeItem(at: url)
            _ = try c.repairEvidence(authorization: a, manifest: m, now: now)
            XCTAssertEqual(backend.data, saved)
            try FileManager.default.removeItem(at: url)
            backend.data = nil
            XCTAssertThrowsError(try c.repairEvidence(authorization: a, manifest: m, now: now))
            XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        }
    }

    func testRepairDoesNotTreatUnreadableOrSymlinkEvidenceAsAbsence() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old), m = try manifest(old, sequence: 15)
            try c.provision(authorization: a, now: now)
            _ = try c.check(authorization: a, manifest: m, now: now)
            let saved = backend.data
            let file = url.appendingPathComponent("checkpoint.json")
            let target = url.appendingPathComponent("other")
            try FileManager.default.moveItem(at: file, to: target)
            let before = try Data(contentsOf: target)
            try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
            XCTAssertThrowsError(try c.repairEvidence(authorization: a, manifest: manifest(old, sequence: 16), now: now))
            XCTAssertEqual(try Data(contentsOf: target), before)
            XCTAssertEqual(backend.data, saved)
        }
    }

    func testInterruptedProvisioningCanResumeOnlyFromExistingProtectedAuthorization() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            backend.commitThenFail = true
            XCTAssertThrowsError(try c.provision(authorization: a, now: now))
            let saved = try XCTUnwrap(backend.data)
            XCTAssertFalse(FileManager.default.fileExists(atPath: url.appendingPathComponent("checkpoint.json").path))
            XCTAssertThrowsError(try c.provision(authorization: a, now: now))
            XCTAssertThrowsError(try c.resumeProvisioning(authorization: authorization(new), now: now))
            try c.resumeProvisioning(authorization: a, now: now)
            XCTAssertEqual(backend.data, saved)
            try c.resumeProvisioning(authorization: a, now: now)
            _ = try c.check(authorization: a, manifest: manifest(old, sequence: 15), now: now)
            XCTAssertThrowsError(try c.resumeProvisioning(authorization: a, now: now))
        }
    }

    func testFailedProvisionWithoutProtectedAnchorCannotBeSilentlyResumed() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            backend.failNextWrite = true
            XCTAssertThrowsError(try c.provision(authorization: a, now: now))
            XCTAssertNil(backend.data)
            XCTAssertThrowsError(try c.resumeProvisioning(authorization: a, now: now))
            XCTAssertNil(backend.data)
        }
    }

    func testProtectedAnchorPersistsObservedTimeAndRejectsRollbackOfClock() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            let m = try manifest(old, sequence: 15)
            try c.provision(authorization: a, now: now)
            guard case .available(let current) = try c.check(authorization: a, manifest: m, now: now+600) else {
                return XCTFail("expected current release")
            }
            let observed = try ProtectedAnchorSnapshot.load(XCTUnwrap(backend.data))
            XCTAssertEqual(observed.timeFloor, now+600)
            XCTAssertThrowsError(try c.check(authorization: a, manifest: m, now: now+200))
            XCTAssertThrowsError(try c.withCurrent(current, now: now+200) { XCTFail("clock rollback entered install") })
            try c.withCurrent(current, now: now+700) {}
            XCTAssertEqual(try ProtectedAnchorSnapshot.load(XCTUnwrap(backend.data)).timeFloor, now+700)
        }
    }

    func testExplicitEvidenceRepairRequiresProtectedAnchorAndAuthenticCurrentOrHigherState() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            let m = try manifest(old, sequence: 15)
            try c.provision(authorization: a, now: now)
            _ = try c.check(authorization: a, manifest: m, now: now)
            let established = backend.data
            let file = url.appendingPathComponent("checkpoint.json")
            try FileManager.default.removeItem(at: file)
            XCTAssertThrowsError(try c.check(authorization: a, manifest: m, now: now))
            XCTAssertThrowsError(try c.repairEvidence(authorization: a, manifest: manifest(old, sequence: 14), now: now))
            XCTAssertEqual(backend.data, established)
            guard case .available(let recovered) = try c.repairEvidence(authorization: a, manifest: m, now: now) else {
                return XCTFail("exact protected match should restore evidence")
            }
            try c.withCurrent(recovered, now: now) {}
            XCTAssertEqual(backend.data, established)
            try Data([0]).write(to: file)
            guard case .available(let advanced) = try c.repairEvidence(authorization: a, manifest: manifest(old, sequence: 16), now: now) else {
                return XCTFail("newer authentic evidence should recover")
            }
            XCTAssertEqual(advanced.checkpoint.sequence, 16)
            try FileManager.default.removeItem(at: file)
            backend.data = nil
            XCTAssertThrowsError(try c.repairEvidence(authorization: a, manifest: manifest(old, sequence: 17), now: now))
            XCTAssertNil(backend.data)
        }
    }

    func testRepairCannotDiscardAuthenticPendingEvidence() throws {
        try withRotatingStore { url, _ in
            let backend = FixtureAnchorBackend()
            let c = ProtectedAnchorCoordinator(directory: url, authority: try authority(), backend: backend, policy: policy)
            let a = try authorization(old)
            try c.provision(authorization: a, now: now)
            _ = try c.check(authorization: a, manifest: manifest(old, sequence: 15), now: now)
            let prior = backend.data
            backend.failNextWrite = true
            let pending = try manifest(old, sequence: 17)
            XCTAssertThrowsError(try c.check(authorization: a, manifest: pending, now: now))
            XCTAssertThrowsError(try c.repairEvidence(authorization: a, manifest: manifest(old, sequence: 16), now: now))
            XCTAssertEqual(backend.data, prior)
            guard case .available(let result) = try c.check(authorization: a, manifest: pending, now: now) else {
                return XCTFail("pending evidence should recover normally")
            }
            XCTAssertEqual(result.checkpoint.sequence, 17)
        }
    }


    func testProtectedDPKBackendUsesScopedCompareAndSwapAndNoFallback() throws {
        let gateway = SyntheticDPKGateway()
        let b = try DPKAnchorBackend.fixture(teamID:"ABCDEFGHIJ",helperIdentifier:"test.example.app.verqod",product:"test.example.app",rootID:sha256Hex(root.publicKey.rawRepresentation),gateway:gateway)
        let a = try authorization(old)
        let first = try snapshot(a, manifest(old, sequence: 15)).bytes()
        let second = try snapshot(a, manifest(old, sequence: 16)).bytes()
        XCTAssertNil(try b.read())
        try b.replace(expected: nil, with: first)
        XCTAssertEqual(try b.read(), first)
        try b.replace(expected: first, with: second)
        XCTAssertEqual(try b.read(), second)
        XCTAssertThrowsError(try b.replace(expected: first, with: second))
        XCTAssertEqual(try b.read(), second)
        XCTAssertEqual(gateway.lastQuery?[kSecAttrAccessGroup as String] as? String, "ABCDEFGHIJ.test.example.app.verqod")
        XCTAssertEqual(gateway.lastQuery?[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(gateway.lastQuery?[kSecAttrSynchronizable as String] as? Bool, false)
        gateway.forcedStatus = errSecInteractionNotAllowed
        XCTAssertThrowsError(try b.read())
    }
    func testProtectedDPKBackendNeverAcceptsRollbackOrMetadataMismatch() throws {
        let gateway = SyntheticDPKGateway()
        let b = try DPKAnchorBackend.fixture(teamID:"ABCDEFGHIJ",helperIdentifier:"test.example.app.verqod",product:"test.example.app",rootID:sha256Hex(root.publicKey.rawRepresentation),gateway:gateway)
        let a = try authorization(old)
        let first = try snapshot(a, manifest(old, sequence: 15)).bytes()
        let second = try snapshot(a, manifest(old, sequence: 16)).bytes()
        try b.replace(expected: nil, with: second)
        XCTAssertThrowsError(try b.replace(expected: second, with: first))
        XCTAssertEqual(try b.read(), second)
        gateway.digest = Data(repeating: 0, count: 32)
        XCTAssertThrowsError(try b.read())
    }

    func testPublicHostPreviewAuthenticatesRootAndReleaseAndRejectsWrongRoot() throws {
        let host=try ApplicationBundlePolicy(teamID:"ABCDEFGHIJ",bundleID:"test.example.app",version:"0.5.0",build:5,executable:"Host",entitlements:[:])
        func configuration(_ key:Data)throws->VerqodConfiguration {
            try VerqodConfiguration(hostPolicy:host,officialBuild:true,rootPublicKey:key,minimumEpoch:1,minimumSequence:10,
                minimumLaunchableBuild:5,runningOS:"14.4.0",releaseBase:"https://github.com/example/product/releases/download/",
                assetPrefix:"Example-",maximumAssetBytes:1024,authorizationEndpoint:"https://github.com/example/product/releases/download/update/authorization.json",
                manifestEndpoint:"https://github.com/example/product/releases/download/update/manifest.json",
                manualReleaseURL:"https://github.com/example/product/releases",redirectHosts:[],
                helperName:"VerqodHelper.app",helperExecutable:"VerqodHelper",helperIdentifier:"test.example.app.verqod")
        }
        let grant=try authorization(old)
        let m=ReleaseManifest(product:"test.example.app",channel:"stable",version:"0.6.0",build:6,sequence:15,
            issuedAt:now-30,expiresAt:now+1800,minimumOS:"14.0.0",
            assetURL:"https://github.com/example/product/releases/download/v0.6.0/Example-0.6.0.aar",
            assetSize:10,sha256:String(repeating:"a",count:64))
        let bytes=try m.canonicalBytes()
        let envelope=try SignedEnvelope(keyID:sha256Hex(old.publicKey.rawRepresentation),payload:bytes,
            signature:old.signature(for:ReleaseManifest.signingBytes(bytes))).canonicalBytes()
        let client=VerqodHostClient(configuration:try configuration(root.publicKey.rawRepresentation))
        guard case .available(let offer)=try client.inspect(authorization:grant,manifest:envelope,now:now) else{return XCTFail("missing signed preview")}
        XCTAssertEqual(offer.version,"0.6.0")
        XCTAssertThrowsError(try client.inspect(authorization:grant,manifest:envelope+Data([0]),now:now))
        let wrong=VerqodHostClient(configuration:try configuration(new.publicKey.rawRepresentation))
        XCTAssertThrowsError(try wrong.inspect(authorization:grant,manifest:envelope,now:now))
    }

}
private final class FixtureAnchorBackend: AnchorBackend {
    var data: Data?
    var failNextWrite = false
    var commitThenFail = false
    var failRead = false
    func read() throws -> Data? {
        if failRead { throw UpdateError.checkpointUnavailable }
        return data
    }
    func replace(expected: Data?, with value: Data) throws {
        if failNextWrite { failNextWrite = false; throw UpdateError.checkpointUnavailable }
        guard data == expected else { throw UpdateError.checkpointUnavailable }
        data = value
        if commitThenFail { commitThenFail = false; throw UpdateError.checkpointUnavailable }
    }
}


private final class SyntheticDPKGateway: DPKSecItemGateway {
    var data: Data?
    var digest: Data?
    var lastQuery: [String: Any]?
    var forcedStatus: OSStatus?
    func copy(_ query: [String: Any]) -> (OSStatus, [String: Any]?) {
        lastQuery = query
        if let forcedStatus { return (forcedStatus, nil) }
        guard let data, let digest else { return (errSecItemNotFound,nil) }
        return (errSecSuccess, [kSecValueData as String: data, kSecAttrGeneric as String: digest,
            kSecAttrService as String: query[kSecAttrService as String]!,
            kSecAttrAccount as String: query[kSecAttrAccount as String]!,
            kSecAttrAccessGroup as String: query[kSecAttrAccessGroup as String]!,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly])
    }
    func add(_ values: [String: Any]) -> OSStatus {
        lastQuery = values
        if data != nil { return errSecDuplicateItem }
        data = values[kSecValueData as String] as? Data
        digest = values[kSecAttrGeneric as String] as? Data
        return errSecSuccess
    }
    func update(_ query: [String: Any], _ values: [String: Any]) -> OSStatus {
        lastQuery = query
        guard data != nil, query[kSecAttrGeneric as String] as? Data == digest else { return errSecItemNotFound }
        data = values[kSecValueData as String] as? Data
        digest = values[kSecAttrGeneric as String] as? Data
        return errSecSuccess
    }
}
