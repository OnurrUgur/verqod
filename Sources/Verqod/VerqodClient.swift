import Foundation

/// Immutable compiled trust and distribution configuration. Never construct
/// the root key, allowed origins, helper identity or security floor from a
/// release response, user-provided IPC, or mutable unsigned file.
public struct VerqodConfiguration:Sendable {
    public let hostPolicy:ApplicationBundlePolicy
    public let officialBuild:Bool
    public let manualReleaseURL:URL
    let rootPublicKey:Data
    let minimumEpoch:UInt64,minimumSequence:UInt64,minimumLaunchableBuild:UInt64
    let runningOS:String,releaseBase:String,assetPrefix:String
    let maximumAssetBytes:Int
    let authorizationSpec:DownloadSpec,manifestSpec:DownloadSpec
    let metadataOrigin:String?
    let redirectHosts:Set<String>
    let helperName:String,helperExecutable:String,helperIdentifier:String

    public init(hostPolicy:ApplicationBundlePolicy,officialBuild:Bool,rootPublicKey:Data,
                minimumEpoch:UInt64,minimumSequence:UInt64,minimumLaunchableBuild:UInt64,
                runningOS:String,releaseBase:String,assetPrefix:String,maximumAssetBytes:Int,
                authorizationEndpoint:String,manifestEndpoint:String,manualReleaseURL:String,
                redirectHosts:Set<String>,helperName:String,helperExecutable:String,helperIdentifier:String,metadataOrigin:String?=nil)throws {
        _=try RootKeyAuthority(product:hostPolicy.bundleID,rootPublicKey:rootPublicKey,minimumEpoch:minimumEpoch,minimumSequence:minimumSequence)
        _=try OfficialIdentity(teamID:hostPolicy.teamID,bundleID:helperIdentifier)
        guard (1...ArchiveLimits.production.maximumTotalBytes).contains(maximumAssetBytes),minimumLaunchableBuild>0,
              helperIdentifier != hostPolicy.bundleID,
              helperName.hasSuffix(".app"),!helperExecutable.isEmpty,redirectHosts.count<=8,
              redirectHosts.allSatisfy(isCanonicalDNSHost) else{throw UpdateError.invalidConfiguration}
        let metadataRedirects: Set<String> = metadataOrigin==nil && URLComponents(string:releaseBase)?.host=="github.com" ? redirectHosts.intersection(["release-assets.githubusercontent.com"]) : []
        let auth=try DownloadSpec(endpoint:authorizationEndpoint,maximumBytes:96*1024,expectedBytes:nil,redirectHosts:metadataRedirects)
        let manifest=try DownloadSpec(endpoint:manifestEndpoint,maximumBytes:96*1024,expectedBytes:nil,redirectHosts:metadataRedirects)
        let manual=try DownloadSpec(endpoint:manualReleaseURL,maximumBytes:1,expectedBytes:nil,redirectHosts:[])
        guard let releaseHost=URLComponents(string:releaseBase)?.host else{throw UpdateError.invalidConfiguration}
        if let metadataOrigin {
            guard let origin=URLComponents(string:metadataOrigin),let host=origin.host,
                  origin.scheme=="https",isCanonicalDNSHost(host),origin.percentEncodedHost==host,
                  origin.user==nil,origin.password==nil,origin.port==nil,origin.path.isEmpty,
                  origin.query==nil,origin.fragment==nil,metadataOrigin=="https://"+host,
                  host != releaseHost,auth.endpoint.host==host,manifest.endpoint.host==host,
                  auth.endpoint != manifest.endpoint else{throw UpdateError.invalidConfiguration}
        }else{
            // Legacy same-origin configuration remains readable; official new
            // integrations should compile a distinct stable metadata origin.
            guard auth.endpoint.host==releaseHost,manifest.endpoint.host==releaseHost else{throw UpdateError.invalidConfiguration}
        }
        // Validate the base transport naming policy up-front, using the root's
        // syntactically valid public key only as a placeholder; never use it to
        // verify an online release.
        _=try UpdatePolicy(product:hostPolicy.bundleID,channel:"stable",officialBuild:true,publicKey:rootPublicKey,
                          installedVersion:hostPolicy.version,installedBuild:hostPolicy.build,runningOS:runningOS,
                          releaseBase:releaseBase,assetPrefix:assetPrefix,assetExtension:"aar",maximumArchiveSize:UInt64(maximumAssetBytes),
                          minimumSequence:minimumSequence,checkpoint:.firstUse)
        self.hostPolicy=hostPolicy;self.officialBuild=officialBuild;self.rootPublicKey=rootPublicKey
        self.minimumEpoch=minimumEpoch;self.minimumSequence=minimumSequence;self.minimumLaunchableBuild=minimumLaunchableBuild
        self.runningOS=runningOS;self.releaseBase=releaseBase;self.assetPrefix=assetPrefix;self.maximumAssetBytes=maximumAssetBytes
        authorizationSpec=auth;manifestSpec=manifest;self.metadataOrigin=metadataOrigin;self.manualReleaseURL=manual.endpoint;self.redirectHosts=redirectHosts
        self.helperName=helperName;self.helperExecutable=helperExecutable;self.helperIdentifier=helperIdentifier
    }
    func authority()throws->RootKeyAuthority {
        try RootKeyAuthority(product:hostPolicy.bundleID,rootPublicKey:rootPublicKey,minimumEpoch:minimumEpoch,minimumSequence:minimumSequence)
    }
    func policy(_ online:Data,_ floor:UInt64,_ checkpoint:CheckpointState)throws->UpdatePolicy {
        try UpdatePolicy(product:hostPolicy.bundleID,channel:"stable",officialBuild:officialBuild,publicKey:online,
            installedVersion:hostPolicy.version,installedBuild:hostPolicy.build,runningOS:runningOS,releaseBase:releaseBase,
            assetPrefix:assetPrefix,assetExtension:"aar",maximumArchiveSize:UInt64(maximumAssetBytes),minimumSequence:max(minimumSequence,floor),checkpoint:checkpoint)
    }
}

/// Verified public signed evidence only; helper re-verifies it against its
/// own protected authority before explicit setup/repair.
public struct VerqodCheckpointEvidence:Sendable {
    public let authorization:Data
    public let manifest:Data
}

public struct VerqodUpdateOffer:Sendable {
    public var version:String{release.manifest.version}
    public var build:UInt64{release.manifest.build}
    public var downloadBytes:UInt64{release.manifest.assetSize}
    fileprivate let authorization:Data
    fileprivate let manifest:Data
    fileprivate let release:VerifiedRelease
}
public enum VerqodCheckResult:Sendable {
    case available(VerqodUpdateOffer),upToDate,noInstallableUpdate,requiresNewerOS(String)
}
public enum VerqodInstallPreflight:Sendable {
    case automaticEligible
    /// The reason is for logs. Its words can change in any version.
    case manual(URL,reason:String)
}
public struct VerqodPreparedUpdate:Sendable {
    fileprivate let offer:VerqodUpdateOffer
    fileprivate let materialDirectory:URL
    /// Deletes the unused download after checking that it is still our own folder.
    /// Call it when the update is not started after all, or after `start` failed.
    public func discard() {
        try? HelperMaterial.removeUnused(directory:materialDirectory,authorization:offer.authorization,manifest:offer.manifest,
            assetBytes:Int(clamping:offer.release.manifest.assetSize),assetSHA256:offer.release.manifest.sha256)
    }
}
public final class VerqodHostHandoff: @unchecked Sendable {
    private let child:OneShotHelperSession
    fileprivate init(child:OneShotHelperSession){self.child=child}
    /// Only after all host state has been safely persisted and the application
    /// is about to exit normally. If termination is cancelled, abort instead.
    public func releaseForHostExit()throws{try child.releaseForHostExit()}
    public func abortWhileHostAlive()->Bool{child.abortWhileHostAlive()}
}

/// Host-side preview and explicit installation handoff. Preview is not
/// anti-rollback authority: the isolated helper's real DPK anchor is decisive.
public struct VerqodHostClient:Sendable {
    public let configuration:VerqodConfiguration
    public init(configuration:VerqodConfiguration){self.configuration=configuration}
    func inspect(authorization:Data,manifest:Data,now:Int64)throws->VerqodCheckResult {
        guard configuration.officialBuild else{throw UpdateError.unsupportedBuild}
        let grant=try configuration.authority().verify(envelope:authorization,now:now,previous:nil)
        switch try grant.verifyRelease(envelope:manifest,now:now,checkpoint:.firstUse,policy:configuration.policy) {
        case .available(let release):
            return .available(VerqodUpdateOffer(authorization:authorization,manifest:manifest,release:release))
        case .upToDate:return .upToDate
        case .noInstallableUpdate:return .noInstallableUpdate
        case .requiresNewerOS(let minimum,_):return .requiresNewerOS(minimum)
        }
    }
    public func verifiedHelperExecutable()throws->URL {
        guard configuration.officialBuild else{throw UpdateError.unsupportedBuild}
        return try NestedHelperIdentity.fromRunningHost(policy:configuration.hostPolicy,
            helperName:configuration.helperName,helperExecutable:configuration.helperExecutable,
            helperIdentifier:configuration.helperIdentifier).executable
    }
    public func fetchCheckpointEvidence(for operation:VerqodCheckpointOperation?=nil) async throws->VerqodCheckpointEvidence {
        guard configuration.officialBuild else{throw UpdateError.unsupportedBuild}
        if operation == .resumeProvisioning {
            let auth=try await NativeTransport.fetch(spec:configuration.authorizationSpec)
            _=try AnchorReconciler.verify(evidence:SignedAnchorEvidence(authorizationEnvelope:auth,manifestEnvelope:nil),
                authority:configuration.authority(),policy:configuration.policy)
            return VerqodCheckpointEvidence(authorization:auth,manifest:Data([0]))
        }
        async let auth=NativeTransport.fetch(spec:configuration.authorizationSpec)
        async let manifest=NativeTransport.fetch(spec:configuration.manifestSpec)
        let evidence=try await VerqodCheckpointEvidence(authorization:auth,manifest:manifest)
        _=try inspect(authorization:evidence.authorization,manifest:evidence.manifest,now:Int64(Date().timeIntervalSince1970))
        return evidence
    }
    /// Call only as an explicit user UI action, never on startup or after
    /// missing state automatically. The helper requests fresh native local
    /// authentication and validates the exact signed operation independently.
    public func performCheckpointOperation(_ operation:VerqodCheckpointOperation,
                                           evidence:VerqodCheckpointEvidence) async throws->VerqodCheckpointStatus {
        guard configuration.officialBuild,operation != .confirmManualRecovery,operation != .confirmMalformedMarkerRecovery else{throw UpdateError.unsupportedBuild}
        if operation == .resumeProvisioning {
            guard evidence.manifest==Data([0]) else{throw UpdateError.invalidConfiguration}
            _=try AnchorReconciler.verify(evidence:SignedAnchorEvidence(authorizationEnvelope:evidence.authorization,manifestEnvelope:nil),
                authority:configuration.authority(),policy:configuration.policy)
        }else{
            _=try inspect(authorization:evidence.authorization,manifest:evidence.manifest,now:Int64(Date().timeIntervalSince1970))
        }
        return try await Task.detached {
            let directory=try HelperMaterial.write(authorization:evidence.authorization,manifest:evidence.manifest,asset:Data([0]),maximumAssetBytes:1)
            let digest=CheckpointControlBinding.digest(operation:operation,authorization:evidence.authorization,manifest:evidence.manifest)
            try OneShotHelperSession.performControl(configuration:configuration,operation:operation,materialDirectory:directory,digest:digest)
            return .ready
        }.value
    }
    /// Explicit recovery after manual reinstall. The host must hold its
    /// exclusive update lease and validate the exact persistent marker ID
    /// before/after this call. No mutation/reset of the protected anchor.
    public func confirmManualRecovery(transaction:UUID,evidence:VerqodCheckpointEvidence) async throws {
        guard configuration.officialBuild else{throw UpdateError.unsupportedBuild}
        _=try inspect(authorization:evidence.authorization,manifest:evidence.manifest,now:Int64(Date().timeIntervalSince1970))
        try await Task.detached {
            let operation=VerqodCheckpointOperation.confirmManualRecovery
            let directory=try HelperMaterial.write(authorization:evidence.authorization,manifest:evidence.manifest,asset:Data([0]),maximumAssetBytes:1)
            let digest=CheckpointControlBinding.digest(operation:operation,authorization:evidence.authorization,manifest:evidence.manifest)
            try OneShotHelperSession.performControl(configuration:configuration,operation:operation,materialDirectory:directory,digest:digest,transaction:transaction)
        }.value
    }
    /// Malformed regular marker recovery uses a fresh recovery-control ID,
    /// never a claimed original transaction. App owns the exact opened marker
    /// inode/digest recheck under its exclusive update activity lease.
    public func confirmMalformedMarkerRecovery(caseID:UUID,markerDigest:Data,evidence:VerqodCheckpointEvidence) async throws {
        guard configuration.officialBuild,markerDigest.count==32 else{throw UpdateError.invalidConfiguration}
        _=try inspect(authorization:evidence.authorization,manifest:evidence.manifest,now:Int64(Date().timeIntervalSince1970))
        try await Task.detached {
            let operation=VerqodCheckpointOperation.confirmMalformedMarkerRecovery
            let directory=try HelperMaterial.write(authorization:evidence.authorization,manifest:evidence.manifest,asset:markerDigest,maximumAssetBytes:32)
            let digest=CheckpointControlBinding.digest(operation:operation,authorization:evidence.authorization,manifest:evidence.manifest,markerDigest:markerDigest)
            try OneShotHelperSession.performControl(configuration:configuration,operation:operation,materialDirectory:directory,digest:digest,transaction:caseID)
        }.value
    }
    public func check() async throws->VerqodCheckResult {
        guard configuration.officialBuild else{throw UpdateError.unsupportedBuild}
        async let auth=NativeTransport.fetch(spec:configuration.authorizationSpec)
        async let manifest=NativeTransport.fetch(spec:configuration.manifestSpec)
        return try await inspect(authorization:auth,manifest:manifest,now:Int64(Date().timeIntervalSince1970))
    }
    public func preflight()->VerqodInstallPreflight {
        guard configuration.officialBuild else{return .manual(configuration.manualReleaseURL,reason:"update engine is not enabled for this build")}
        switch InstallPreflight.inspect(Bundle.runningApplicationURL) {
        case .eligibleForFurtherVerification:return .automaticEligible
        case .manual(let reason):return .manual(configuration.manualReleaseURL,reason:String(describing:reason))
        }
    }
    private func current(_ offer:VerqodUpdateOffer)throws->VerqodUpdateOffer {
        guard case .available(let verified)=try inspect(authorization:offer.authorization,manifest:offer.manifest,now:Int64(Date().timeIntervalSince1970)),
              verified.release.checkpoint==offer.release.checkpoint else{throw UpdateError.invalidValidity}
        return verified
    }
    /// Explicit user action. Download and verify, then persist only public
    /// update evidence. The helper will independently check everything again.
    /// `progress` gets the finished part of the download, from 0 to 1, on any thread.
    public func prepare(_ offer:VerqodUpdateOffer,progress:(@Sendable (Double)->Void)?=nil) async throws->VerqodPreparedUpdate {
        let verified=try current(offer)
        let checked=try await NativeTransport.fetchCheckedArchive(for:verified.release,redirectHosts:configuration.redirectHosts,
            clock:{Int64(Date().timeIntervalSince1970)},progress:progress)
        try Task.checkCancellation()
        let directory=try HelperMaterial.write(authorization:verified.authorization,manifest:verified.manifest,asset:checked.file,
            maximumAssetBytes:configuration.maximumAssetBytes)
        return VerqodPreparedUpdate(offer:verified,materialDirectory:directory)
    }
    /// Actual user consent, durable host saves, and bounded sealed drain are
    /// app responsibilities. Only the verified child+mutual HMAC gate grants
    /// the final handoff. It returns when the helper has checked the new version,
    /// which can take minutes.
    ///
    /// `transaction` must be the one you gave to `VerqodUpdateMarker.begin`; the
    /// ready-made helper refuses any other. `VerqodUpdater` does all of this for you.
    public func start(_ prepared:VerqodPreparedUpdate,gate:UpdateAdmissionGate,drain:UpdateAdmissionGate.Drain,transaction:UUID)async throws->VerqodHostHandoff {
        try await Task.detached{try startAndWait(prepared,gate:gate,drain:drain,transaction:transaction)}.value
    }
    private func startAndWait(_ prepared:VerqodPreparedUpdate,gate:UpdateAdmissionGate,drain:UpdateAdmissionGate.Drain,transaction:UUID)throws->VerqodHostHandoff {
        do {
            let offer=try current(prepared.offer)
            let child=try OneShotHelperSession.start(policy:configuration.hostPolicy,helperName:configuration.helperName,
                helperExecutable:configuration.helperExecutable,helperIdentifier:configuration.helperIdentifier,
                release:offer.release,materialDirectory:prepared.materialDirectory,transaction:transaction,gate:gate,drain:drain)
            return VerqodHostHandoff(child:child)
        }catch{_=gate.cancel(drain);throw error}
    }
}
