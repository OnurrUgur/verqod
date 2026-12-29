import Foundation

/// Internal, narrowly configured staged update evidence. No filesystem swap,
/// no process launch or authorization. The operation coordinator must check
/// the current protected release/authorization and user consent again before
/// revalidation and commit, not accept this object from IPC.
struct StagedUpdateCandidate {
    let prior:NotarizedApplicationEvidence
    let candidate:NotarizedApplicationEvidence
    let stagedAppURL:URL
    private let installed:URL
    private let stage:FixtureStage
    private let decoded:ValidatedArchive
    private let archive:CheckedArchiveFile
    private let currentPolicy:ApplicationBundlePolicy
    private let candidatePolicy:ApplicationBundlePolicy

    static func prepare(archive:CheckedArchiveFile,installed:URL,root:String,current:ApplicationBundlePolicy,
                        candidate:ApplicationBundlePolicy,now:Int64)throws->Self {
        let manifest=archive.release.manifest
        guard archive.release.isFresh(at:now),manifest.product==current.bundleID,
              manifest.channel=="stable",candidate.version==manifest.version,candidate.build==manifest.build,
              current.sameSecurityScope(as:candidate),candidate.build>current.build,
              try StableVersion(candidate.version)>StableVersion(current.version),
              installed.lastPathComponent==root,InstallPreflight.inspect(installed) == .eligibleForFurtherVerification
              else {throw UpdateError.invalidTransition}
        let prior=try NotarizedApplicationVerifier.verify(at:installed,policy:current)
        let decoded=try AARFixtureReader.read(checked:archive,root:root,limits:.production,now:now)
        let stage=try FixtureStage.createSameVolume(from:decoded,installed:installed,product:current.bundleID)
        let stagedURL=try stage.verifiedAppURL()
        try stage.verifyExactContents(decoded)
        let next=try NotarizedApplicationVerifier.verify(at:stagedURL,policy:candidate)
        try stage.verifyExactContents(decoded)
        guard prior.bundle.device==next.bundle.device,prior.bundle.inode != next.bundle.inode,
              prior.bundle.codeID != next.bundle.codeID else{throw UpdateError.invalidTransition}
        return Self(prior:prior,candidate:next,stagedAppURL:stagedURL,installed:installed,
                    stage:stage,decoded:decoded,archive:archive,currentPolicy:current,candidatePolicy:candidate)
    }

    var installedAppURL:URL { installed }
    var stageDirectory:URL { stage.root }
    var verifiedRelease:VerifiedRelease { archive.release }
    func installedExecutable(role:InstalledBundleRole)->URL { installed.appendingPathComponent("Contents/MacOS").appendingPathComponent(role == .candidate ? candidatePolicy.executable:currentPolicy.executable) }
    var authenticatedReleaseDigest:Data { verifiedRelease.authenticatedPayloadDigest }
    func matchesHostBinding(_ binding:HostInstallBinding)->Bool {
        binding.application.path.utf8.elementsEqual(installed.path.utf8) &&
        binding.releaseDigest==authenticatedReleaseDigest &&
        binding.priorCodeID==prior.bundle.codeID &&
        binding.device==prior.bundle.device && binding.inode==prior.bundle.inode
    }
    /// Resolve journal phase from independently verified actual code
    /// identities, not from journal assertions or caller-selected paths.
    func observePair() throws -> (installed:NotarizedApplicationEvidence, retained:NotarizedApplicationEvidence) {
        _ = try stage.verifiedAppURL()
        if let a=try? NotarizedApplicationVerifier.verify(at:installed,policy:currentPolicy),a==prior,
           let b=try? NotarizedApplicationVerifier.verify(at:stagedAppURL,policy:candidatePolicy),b==candidate {
            return (a,b)
        }
        if let a=try? NotarizedApplicationVerifier.verify(at:installed,policy:candidatePolicy),a==candidate,
           let b=try? NotarizedApplicationVerifier.verify(at:stagedAppURL,policy:currentPolicy),b==prior {
            return (a,b)
        }
        throw UpdateError.invalidSignature
    }

    /// No unsigned journal trust: the coordinator first reached authenticated
    /// terminal commit. Recheck exact signed identities immediately before
    /// retiring the no-longer-installable .app path. Never delete data.
    func retireVerifiedTerminalBundle(installedRole:InstalledBundleRole)throws {
        let installedExpected=installedRole == .candidate ? candidate:prior
        let retainedExpected=installedRole == .candidate ? prior:candidate
        let installedPolicy=installedRole == .candidate ? candidatePolicy:currentPolicy
        let retainedPolicy=installedRole == .candidate ? currentPolicy:candidatePolicy
        guard try stage.verifiedAppURL()==stagedAppURL,
              try ApplicationBundleVerifier.verify(at:installed,policy:installedPolicy)==installedExpected.bundle,
              try ApplicationBundleVerifier.verify(at:stagedAppURL,policy:retainedPolicy)==retainedExpected.bundle
            else{throw UpdateError.invalidSignature}
        _=try stage.retireRetainedBundle(expectedDevice:retainedExpected.bundle.device,expectedInode:retainedExpected.bundle.inode)
    }

    func revalidate(now:Int64) throws {
        guard archive.release.isFresh(at:now),
              InstallPreflight.inspect(installed) == .eligibleForFurtherVerification,
              try stage.verifiedAppURL()==stagedAppURL else {throw UpdateError.invalidTransition}
        guard try NotarizedApplicationVerifier.verify(at:installed,policy:currentPolicy)==prior else {
            throw UpdateError.invalidSignature
        }
        try stage.verifyExactContents(decoded)
        guard try NotarizedApplicationVerifier.verify(at:stagedAppURL,policy:candidatePolicy)==candidate else {
            throw UpdateError.invalidSignature
        }
        try stage.verifyExactContents(decoded)
    }
}
