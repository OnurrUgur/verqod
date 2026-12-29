import Foundation

/// Internal helper-facing independent verification of raw signed evidence.
/// The actual signed helper constructs the coordinator from its compiled
/// offline root, release policy and protected backend; installed/current are
/// derived from its containing bundle and verified host policy, not IPC
/// assertions. Staging confers no permission to swap, which requires the
/// authenticated live peer binding and a current protected anchor lease.
enum HelperReleasePreparation {
    static func stage(anchor:ProtectedAnchorCoordinator,authorization:Data,manifestEnvelope:Data,
                      asset:PrivateFile,installed:URL,current:ApplicationBundlePolicy,now:Int64)throws->StagedUpdateCandidate {
        guard case .available(let release)=try anchor.check(authorization:authorization,manifest:manifestEnvelope,now:now)
            else{throw UpdateError.invalidTransition}
        let next=try current.candidatePolicy(for:release)
        let checked=try ArchiveIntegrity.verify(asset,for:release,now:now)
        return try anchor.withCurrent(release,now:now) {
            try StagedUpdateCandidate.prepare(archive:checked,installed:installed,root:installed.lastPathComponent,
                                             current:current,candidate:next,now:now)
        }
    }
}
