import Foundation
import AppKit
import Darwin
import Security

public enum VerqodHelperResult:Sendable,Equatable {
    case committed,restoredPrior,refusedBeforeInstall,needsRecovery
}

/// A helper-only advisory view of protected anchor availability. Paired
/// absence is not proof of a first install; explicit user-authorized
/// provisioning is still required. Never reset an unavailable anchor.
public enum VerqodCheckpointStatus: Equatable,Sendable {
    case unprovisioned,ready,repairRequired,unavailable
}

/// Entry point for the separately signed, hardened nested helper .app.
/// Integrators must compile identical immutable release policy into the host
/// and helper, dedicate the helper's DPK access group, and provide its private
/// anchor directory. Never use the host's vault directory or Keychain group.
public enum VerqodHelperRuntime {
    /// Explicit initial provisioning for a first updater-enabled install, not
    /// a fallback when normal update state is missing. Dedicated signed helper
    /// identity is required; root authorization is independently verified.
    static func provisionInitialCheckpoint(configuration:VerqodConfiguration,anchorDirectory:URL,
                                                  authorization:Data,manifest:Data)throws {
        let anchor=try coordinator(configuration:configuration,directory:anchorDirectory)
        guard anchor.status() == .unprovisioned else{throw UpdateError.checkpointUnavailable}
        let now=Int64(Date().timeIntervalSince1970)
        // Authenticate and persist protected first-use state before creating
        // Anchor/lock; interruption after CAS remains explicitly resumable.
        if FileManager.default.fileExists(atPath:anchorDirectory.path) {
            try anchor.provisionAfterMigration(authorization:authorization,manifest:manifest,now:now)
        }else{
            try anchor.provisionProtectedFirst(authorization:authorization,now:now)
        }
    }
    public static func checkpointStatus(configuration:VerqodConfiguration,anchorDirectory:URL)->VerqodCheckpointStatus {
        (try? coordinator(configuration:configuration,directory:anchorDirectory).status()) ?? .unavailable
    }
    /// Explicit resume/repair operations require an intact protected
    /// checkpoint. They cannot initialize or reset a lost protected record.
    static func resumeInitialCheckpoint(configuration:VerqodConfiguration,anchorDirectory:URL,authorization:Data)throws {
        try coordinator(configuration:configuration,directory:anchorDirectory)
            .resumeProvisioning(authorization:authorization,now:Int64(Date().timeIntervalSince1970))
    }
    static func repairCheckpointEvidence(configuration:VerqodConfiguration,anchorDirectory:URL,
                                                authorization:Data,manifest:Data)throws {
        _=try coordinator(configuration:configuration,directory:anchorDirectory)
            .repairEvidence(authorization:authorization,manifest:manifest,now:Int64(Date().timeIntervalSince1970))
    }
    private static func coordinator(configuration:VerqodConfiguration,directory:URL)throws->ProtectedAnchorCoordinator {
        guard configuration.officialBuild else{throw UpdateError.unsupportedBuild}
        let backend=try DPKAnchorBackend.native(teamID:configuration.hostPolicy.teamID,helperIdentifier:configuration.helperIdentifier,
            product:configuration.hostPolicy.bundleID,rootPublicKey:configuration.rootPublicKey)
        return ProtectedAnchorCoordinator(directory:directory,authority:try configuration.authority(),backend:backend,policy:configuration.policy)
    }
    private static func ownCodeID()throws->String {
        var code:SecCode?,staticCode:SecStaticCode?,info:CFDictionary?
        guard SecCodeCopySelf([],&code)==errSecSuccess,let code,SecCodeCopyStaticCode(code,[],&staticCode)==errSecSuccess,let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let hash=(info as? [String:Any])?[kSecCodeInfoUnique as String] as? Data,hash.count==20
            else{throw UpdateError.invalidSignature}
        return hash.map{String(format:"%02x",$0)}.joined()
    }
    private static func readCapability()throws->Data {
        let flags=fcntl(STDIN_FILENO,F_GETFL)
        guard flags>=0,fcntl(STDIN_FILENO,F_SETFL,flags|O_NONBLOCK)==0 else{throw UpdateError.invalidTransition}
        let deadline=DispatchTime.now().uptimeNanoseconds+3_000_000_000
        var result=Data(count:32)
        try result.withUnsafeMutableBytes{raw in
            guard let base=raw.baseAddress else{throw UpdateError.invalidConfiguration}
            var offset=0
            while offset<raw.count {
                let now=DispatchTime.now().uptimeNanoseconds
                guard now<deadline else{throw UpdateError.invalidTransition}
                var p=pollfd(fd:STDIN_FILENO,events:Int16(POLLIN),revents:0)
                let status=poll(&p,1,Int32((deadline-now+999_999)/1_000_000))
                if status<0 && errno==EINTR{continue}
                guard status==1,p.revents&Int16(POLLIN) != 0 else{throw UpdateError.invalidTransition}
                let n=Darwin.read(STDIN_FILENO,base.advanced(by:offset),raw.count-offset)
                if n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK){continue}
                guard n>0 else{throw UpdateError.invalidSignature};offset+=n
            }
        }
        return result
    }
    private static func containingHost(configuration:VerqodConfiguration)throws->URL {
        let helper=Bundle.main.bundleURL.standardizedFileURL
        let helpers=helper.deletingLastPathComponent(),contents=helpers.deletingLastPathComponent()
        let host=contents.deletingLastPathComponent()
        guard Bundle.main.bundleIdentifier==configuration.helperIdentifier,
              helper.lastPathComponent==configuration.helperName,helpers.lastPathComponent=="Helpers",
              contents.lastPathComponent=="Contents",host.pathExtension=="app",
              host.path==host.resolvingSymlinksInPath().standardizedFileURL.path
            else{throw UpdateError.invalidSignature}
        return host
    }

    /// Dedicated checkpoint-control helper invocation. Nothing mutates before
    /// exact signed host + fresh inherited capability + operation-bound
    /// confirmation + fresh OS-mediated local approval. No host exit/swap.
    @MainActor
    public static func runCheckpointControl(configuration:VerqodConfiguration,anchorDirectory:URL,
                                            arguments:[String]=CommandLine.arguments) async -> Int32 {
        var mutationAttempted=false
        do {
            guard configuration.officialBuild,arguments.count==6,arguments[2]=="--verqod-checkpoint-control",
                  let transaction=UUID(uuidString:arguments[3]),
                  let operation=VerqodCheckpointOperation(rawValue:arguments[5]) else{throw UpdateError.invalidConfiguration}
            let parent=getppid();guard parent>1 else{throw UpdateError.invalidSignature}
            let installed=try containingHost(configuration:configuration)
            let capability=try readCapability()
            let malformed=operation == .confirmMalformedMarkerRecovery
            let raw=try HelperMaterial.read(directory:URL(fileURLWithPath:arguments[4]),maximumAssetBytes:malformed ? 32:1)
            let asset=try raw.asset.data(maximum:32)
            guard malformed ? asset.count==32 : asset==Data([0]) else{throw UpdateError.invalidConfiguration}
            let now=Int64(Date().timeIntervalSince1970)
            if operation == .resumeProvisioning {
                guard raw.manifest==Data([0]) else{throw UpdateError.invalidConfiguration}
                _=try AnchorReconciler.verify(evidence:SignedAnchorEvidence(authorizationEnvelope:raw.authorization,manifestEnvelope:nil),
                    authority:configuration.authority(),policy:configuration.policy)
            }else{
                let grant=try configuration.authority().verify(envelope:raw.authorization,now:now,previous:nil)
                _=try grant.verifyRelease(envelope:raw.manifest,now:now,checkpoint:.firstUse,policy:configuration.policy)
            }
            let anchor=try coordinator(configuration:configuration,directory:anchorDirectory)
            let fd=try LocalUpdateSocket.connect(to:arguments[1],timeoutMilliseconds:3000);defer{close(fd)}
            let proof=try SocketPeerProof.verifyPinnedHost(fd:fd,expectedPID:parent,teamID:configuration.hostPolicy.teamID,
                hostIdentifier:configuration.hostPolicy.bundleID,helperCodeID:try ownCodeID())
            guard proof.application.path==installed.path else{throw UpdateError.invalidSignature}
            let digest=CheckpointControlBinding.digest(operation:operation,authorization:raw.authorization,manifest:raw.manifest,
                markerDigest:malformed ? asset:nil)
            _=try PeerResponse(transaction:transaction,releaseDigest:digest)
                .authenticate(fd:fd,secret:capability,peer:proof,readyTimeoutMilliseconds:180_000,beforeReady:{ _ in
                    try proof.requireLiveConnection(fd)
                    try CheckpointControlBinding.requestLocalConsent(operation)
                    try proof.requireLiveConnection(fd)
                    let status=anchor.status()
                    switch operation {
                    case .provision:guard status == .unprovisioned else{throw UpdateError.checkpointUnavailable}
                    case .resumeProvisioning,.repairEvidence:guard status == .repairRequired else{throw UpdateError.checkpointUnavailable}
                    case .confirmManualRecovery,.confirmMalformedMarkerRecovery:guard status == .ready else{throw UpdateError.checkpointUnavailable}
                    }
                    if operation == .confirmManualRecovery || malformed {
                        let installedEvidence=try NotarizedApplicationVerifier.verify(at:installed,policy:configuration.hostPolicy)
                        guard installedEvidence.bundle.codeID==proof.codeID,installedEvidence.bundle.device==proof.device,
                              installedEvidence.bundle.inode==proof.inode else{throw UpdateError.invalidSignature}
                        try anchor.confirmManualRecovery(authorization:raw.authorization,manifest:raw.manifest,
                            installed:configuration.hostPolicy,minimumLaunchableBuild:configuration.minimumLaunchableBuild,
                            now:Int64(Date().timeIntervalSince1970))
                        try proof.requireLiveConnection(fd)
                        return
                    }
                    mutationAttempted=true
                    // Only this exact user-owned default path may be created,
                    // after live host proof and native local approval.
                    if let home=getpwuid(getuid()).flatMap({$0.pointee.pw_dir.map{String(cString:$0)}}) {
                        let support=URL(fileURLWithPath:home).appendingPathComponent("Library/Application Support")
                        let expected=support.appendingPathComponent("Verqod").appendingPathComponent(configuration.hostPolicy.bundleID).appendingPathComponent("Anchor")
                        if expected.path==anchorDirectory.path {
                            try PrivateCheckpointParent.prepare(anchorDirectory:anchorDirectory,supportRoot:support,product:configuration.hostPolicy.bundleID)
                        }
                    }
                    switch operation {
                    case .provision:try provisionInitialCheckpoint(configuration:configuration,anchorDirectory:anchorDirectory,authorization:raw.authorization,manifest:raw.manifest)
                    case .resumeProvisioning:try resumeInitialCheckpoint(configuration:configuration,anchorDirectory:anchorDirectory,authorization:raw.authorization)
                    case .repairEvidence:try repairCheckpointEvidence(configuration:configuration,anchorDirectory:anchorDirectory,authorization:raw.authorization,manifest:raw.manifest)
                    case .confirmManualRecovery,.confirmMalformedMarkerRecovery:throw UpdateError.invalidTransition
                    }
                    guard anchor.status() == .ready else{throw UpdateError.checkpointUnavailable}
                })
            // Wait for the signed host to authenticate our terminal receipt
            // and close the one-shot socket before exiting/reaping. No status
            // via stdout, no untrusted exit alone authorizes a mutation.
            let deadline=DispatchTime.now().uptimeNanoseconds+3_000_000_000
            while DispatchTime.now().uptimeNanoseconds<deadline {
                var p=pollfd(fd:fd,events:Int16(POLLIN|POLLHUP),revents:0)
                let n=poll(&p,1,100)
                if n<0 && errno==EINTR{continue}
                guard n>=0 else{return 74}
                if n>0 {
                    var byte:UInt8=0
                    let read=Darwin.read(fd,&byte,1)
                    if read==0{try? raw.removeAfterTerminalOutcome();return 0}
                    if read<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK){continue}
                    return 74
                }
            }
            return 74
        }catch{return mutationAttempted ? 74:78}
    }

    @MainActor
    public static func run(configuration:VerqodConfiguration,anchorDirectory:URL,
                           arguments:[String]=CommandLine.arguments) async -> VerqodHelperResult {
        var authorized=false
        do {
            guard configuration.officialBuild,arguments.count==4,let transaction=UUID(uuidString:arguments[2])
                else{throw UpdateError.invalidConfiguration}
            let parent=getppid()
            guard parent>1 else{throw UpdateError.invalidSignature}
            let installed=try containingHost(configuration:configuration)
            let capability=try readCapability()
            let raw=try HelperMaterial.read(directory:URL(fileURLWithPath:arguments[3]),maximumAssetBytes:configuration.maximumAssetBytes)
            // Stateless signature+hash preview first; touching the protected
            // checkpoint before fresh pinned-host consent could give any
            // same-user helper invoker a durable denial-of-service primitive.
            let now=Int64(Date().timeIntervalSince1970)
            let grant=try configuration.authority().verify(envelope:raw.authorization,now:now,previous:nil)
            guard case .available(let preview)=try grant.verifyRelease(envelope:raw.manifest,now:now,checkpoint:.firstUse,policy:configuration.policy)
                else{throw UpdateError.invalidTransition}
            _=try ArchiveIntegrity.verify(raw.asset,for:preview,now:now)
            let anchor=try coordinator(configuration:configuration,directory:anchorDirectory)
            let fd=try LocalUpdateSocket.connect(to:arguments[1],timeoutMilliseconds:3000)
            defer{close(fd)}
            let proof=try SocketPeerProof.verifyPinnedHost(fd:fd,expectedPID:parent,teamID:configuration.hostPolicy.teamID,
                hostIdentifier:configuration.hostPolicy.bundleID,helperCodeID:try ownCodeID())
            guard proof.application.path==installed.path else{throw UpdateError.invalidSignature}
            var prepared:StagedUpdateCandidate?,preparedInstall:RootlessInstallTransaction?
            _=try PeerResponse(transaction:transaction,releaseDigest:preview.authenticatedPayloadDigest)
                .authenticate(fd:fd,secret:capability,peer:proof,readyTimeoutMilliseconds:UpdateTiming.preparationMilliseconds(preview.manifest.assetSize),beforeReady:{ host in
                    try proof.requireLiveConnection(fd)
                    let candidate=try HelperReleasePreparation.stage(anchor:anchor,authorization:raw.authorization,
                        manifestEnvelope:raw.manifest,asset:raw.asset,installed:installed,current:configuration.hostPolicy,
                        now:Int64(Date().timeIntervalSince1970))
                    // Refuse before authorizing host exit if the next app
                    // cannot own the exact isolated protected update store.
                    _=try NestedHelperIdentity.verify(inHost:candidate.stagedAppURL,
                        policy:configuration.hostPolicy.candidatePolicy(for:preview),helperName:configuration.helperName,
                        helperExecutable:configuration.helperExecutable,helperIdentifier:configuration.helperIdentifier,expectedConfiguration:configuration,
                        satisfiableFloors:grant.satisfiableFloors,requireSealedConfiguration:true)
                    guard candidate.authenticatedReleaseDigest==preview.authenticatedPayloadDigest,
                          candidate.prior.bundle.codeID==proof.codeID,candidate.prior.bundle.device==proof.device,
                          candidate.prior.bundle.inode==proof.inode else{throw UpdateError.invalidSignature}
                    try proof.requireLiveConnection(fd)
                    preparedInstall=try RootlessInstallTransaction.prepareAuthenticated(candidate,host:host,minimumLaunchableBuild:configuration.minimumLaunchableBuild)
                    try proof.requireLiveConnection(fd)
                    prepared=candidate
                })
            guard let staged=prepared,let install=preparedInstall else{throw UpdateError.invalidTransition}
            authorized=true
            let swap=install.swapAuthenticated(anchor:anchor,now:{Int64(Date().timeIntervalSince1970)},hostExitTimeoutMilliseconds:15_000)
            if swap != .pendingHealth {
                // No candidate launch has been attempted in this branch.
                guard install.verifyUnchangedPriorBeforeAnyCandidateLaunch() == .priorRestoredPendingHealth else{return .needsRecovery}
                let result=await restoreReadiness(staged:staged,install:install)
                if result == .restoredPrior {
                    install.retireTerminalRetainedCopy(installedRole:.prior)
                    try? raw.removeAfterTerminalOutcome()
                }
                return result
            }
            let listener=try LocalUpdateSocket.Listener()
            // Throws only when the outcome is unknown, such as a timeout. No
            // rollback in that branch even if no socket was received. A new
            // version that never started or already ended goes on below.
            let launched=try await LaunchServicesCandidate.launch(staged:staged,transaction:transaction,readinessSocket:listener.path)
            do {
                let watch=launched.exitWatch()
                let readyFD=try listener.accept(timeoutMilliseconds:UpdateTiming.restartMilliseconds,whileWaiting:watch.check)
                defer{close(readyFD)}
                let receipt=try CandidateReadinessChallenge(transaction:transaction,releaseDigest:staged.authenticatedReleaseDigest)
                    .authenticate(fd:readyFD,launched:launched,staged:staged)
                guard install.commitAuthenticatedCandidate(receipt,fd:readyFD) == .committed else{return .needsRecovery}
                install.retireTerminalRetainedCopy(installedRole:.candidate)
                try? raw.removeAfterTerminalOutcome()
                return .committed
            }catch {
                // Do not kill an unready candidate. Only an actual observed
                // terminated instance permits an automatic rollback.
                guard let stopped=await launched.stoppedProof(timeoutMilliseconds:20_000),
                      install.restorePriorAfterStoppedCandidate(stopped) == .priorRestoredPendingHealth
                    else{return .needsRecovery}
                let result=await restoreReadiness(staged:staged,install:install)
                if result == .restoredPrior {
                    install.retireTerminalRetainedCopy(installedRole:.prior)
                    try? raw.removeAfterTerminalOutcome()
                }
                return result
            }
        }catch{return authorized ? .needsRecovery:.refusedBeforeInstall}
    }

    @MainActor private static func restoreReadiness(staged:StagedUpdateCandidate,install:RootlessInstallTransaction) async -> VerqodHelperResult {
        do {
            let listener=try LocalUpdateSocket.Listener()
            let launched=try await LaunchServicesCandidate.launch(staged:staged,transaction:install.transaction,
                readinessSocket:listener.path,role:.prior)
            let watch=launched.exitWatch()
            let fd=try listener.accept(timeoutMilliseconds:UpdateTiming.restartMilliseconds,whileWaiting:watch.check)
            defer{close(fd)}
            let receipt=try CandidateReadinessChallenge(transaction:install.transaction,releaseDigest:staged.authenticatedReleaseDigest)
                .authenticate(fd:fd,launched:launched,staged:staged,role:.prior)
            return install.confirmRestoredPrior(receipt,fd:fd) == .restoredPrior ? .restoredPrior:.needsRecovery
        }catch{return .needsRecovery}
    }
}

/// Candidate-side callback. The host must invoke this only AFTER its real
/// initialization, storage/credential continuity and readiness checks. No
/// secret is sent, and a closed socket is not a claim of update success.
public enum VerqodCandidateStartup {
    /// Unhealthy candidate remains live long enough for the helper to bind
    /// exact LaunchServices identity and authenticate an explicit refusal.
    /// It never sends the success echo and must terminate after this returns:
    /// the helper waits 20 seconds for that before it leaves things as they are.
    public static func refuseAfterFailedStartup(configuration:VerqodConfiguration,
                                                arguments:[String]=CommandLine.arguments) async throws {
        let indices=arguments.indices.filter{arguments[$0]=="--verqod-ready-socket"}
        guard !indices.isEmpty else{return}
        guard configuration.officialBuild,indices.count==1,let index=indices.first,arguments.indices.contains(index+1)
            else{throw UpdateError.invalidConfiguration}
        let path=arguments[index+1]
        try await Task.detached {
            let fd=try LocalUpdateSocket.connect(to:path,timeoutMilliseconds:3000)
            defer{close(fd)}
            let peer=try SocketPeerProof.verifyOfficialHelper(fd:fd,teamID:configuration.hostPolicy.teamID,helperIdentifier:configuration.helperIdentifier)
            try CandidateReadinessChallenge.respondAfterFailedApplicationStartup(fd:fd,peer:peer)
        }.value
    }
    public static func reportAfterSuccessfulStartup(arguments:[String]=CommandLine.arguments) async throws {
        let indices=arguments.indices.filter{arguments[$0]=="--verqod-ready-socket"}
        guard !indices.isEmpty else{return}
        guard indices.count==1,let index=indices.first,arguments.indices.contains(index+1)
            else{throw UpdateError.invalidConfiguration}
        let path=arguments[index+1]
        try await Task.detached {
            let fd=try LocalUpdateSocket.connect(to:path,timeoutMilliseconds:3000)
            defer{close(fd)}
            try CandidateReadinessChallenge.respondAfterApplicationReady(fd:fd)
            // Keep the exact authenticated peer live during commit. A
            // timeout/close is not a result or authorization to modify data.
            let deadline=DispatchTime.now().uptimeNanoseconds+600_000_000_000
            while DispatchTime.now().uptimeNanoseconds<deadline {
                var p=pollfd(fd:fd,events:Int16(POLLIN|POLLHUP),revents:0)
                let status=poll(&p,1,100)
                if status<0 && errno==EINTR{continue}
                if status<0{throw UpdateError.invalidTransition}
                if status>0{
                    var byte:UInt8=0
                    let n=Darwin.read(fd,&byte,1)
                    if n==0{return}
                    if n<0 && (errno==EAGAIN || errno==EINTR || errno==EWOULDBLOCK){continue}
                    throw UpdateError.invalidTransition
                }
            }
            throw UpdateError.invalidTransition
        }.value
    }
}
