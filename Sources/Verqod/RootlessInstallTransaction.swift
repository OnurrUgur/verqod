import Foundation
import AppKit
import Darwin

/// Internal transaction primitive. Production callers must hold the sole
/// authenticated helper operation, validate the live protected checkpoint
/// and prove host/candidate process state. No public install entry yet.
enum RootlessInstallOutcome: Equatable {
    case pendingHealth, committed, priorRestoredPendingHealth, restoredPrior, needsRecovery
}

final class RootlessInstallTransaction {
    private let staged:StagedUpdateCandidate
    let journalDirectory:URL
    private let journal:DurableRecoveryJournal
    // Trusted compiled/signed security floor. Never reconstruct from an
    // untrusted journal or IPC request.
    private let minimumLaunchableBuild:UInt64
    private let host:AuthenticatedPinnedHost?
    let transaction:UUID
    private init(staged:StagedUpdateCandidate,journalDirectory:URL,minimumLaunchableBuild:UInt64,host:AuthenticatedPinnedHost?,transaction:UUID) {
        self.staged=staged;self.journalDirectory=journalDirectory;self.host=host;self.transaction=transaction
        self.minimumLaunchableBuild=minimumLaunchableBuild
        journal=DurableRecoveryJournal(directory:journalDirectory)
    }
    private static func recoveryIdentity(_ evidence:NotarizedApplicationEvidence)->RecoveryBundleIdentity {
        let bundle=evidence.bundle
        return RecoveryBundleIdentity(device:bundle.device,inode:bundle.inode,codeDigest:sha256Hex(Data(bundle.wholeCodeID.utf8)))
    }
    private func observations()throws->(RecoveryBundleIdentity,RecoveryBundleIdentity) {
        let actual=try staged.observePair()
        return (Self.recoveryIdentity(actual.installed),Self.recoveryIdentity(actual.retained))
    }
    /// Actual helper path: stage/archive must have been independently verified
    /// by the running helper using compiled trust policy, not received as a
    /// caller-provided Codable value or asserted installed path.
    static func prepareAuthenticated(_ staged:StagedUpdateCandidate,host:AuthenticatedPinnedHost,
                                     minimumLaunchableBuild:UInt64)throws->RootlessInstallTransaction {
        guard staged.matchesHostBinding(host.binding) else{throw UpdateError.invalidSignature}
        return try prepare(staged,minimumLaunchableBuild:minimumLaunchableBuild,host:host)
    }

    #if DEBUG
    static func prepare(_ staged:StagedUpdateCandidate,minimumLaunchableBuild:UInt64)throws->RootlessInstallTransaction {
        try prepare(staged,minimumLaunchableBuild:minimumLaunchableBuild,host:nil)
    }
    #endif
    private static func prepare(_ staged:StagedUpdateCandidate,minimumLaunchableBuild:UInt64,host:AuthenticatedPinnedHost?)throws->RootlessInstallTransaction {
        guard minimumLaunchableBuild>0,staged.candidate.bundle.build>=minimumLaunchableBuild,
              InstallPreflight.inspect(staged.installedAppURL) == .eligibleForFurtherVerification else{throw UpdateError.invalidTransition}
        let current=try staged.observePair()
        guard current.installed==staged.prior,current.retained==staged.candidate else{throw UpdateError.invalidTransition}
        let transaction=host?.binding.transaction ?? UUID()
        let directory=staged.installedAppURL.deletingLastPathComponent().appendingPathComponent(".native-updater-journal-"+transaction.uuidString)
        guard mkdir(directory.path,0o700)==0 else{throw UpdateError.checkpointUnavailable}
        let tx=Self(staged:staged,journalDirectory:directory,minimumLaunchableBuild:minimumLaunchableBuild,host:host,transaction:transaction)
        try tx.journal.prepare(transaction:transaction,prior:recoveryIdentity(staged.prior),candidate:recoveryIdentity(staged.candidate))
        return tx
    }

    /// Actual helper swap gate: bound signed host, observed process exit and
    /// exact authenticated release must all agree. The protected checkpoint
    /// lease spans the transaction; detection of another active registered
    /// instance postpones rather than terminates it. This is still an internal
    /// integration primitive; production host consent/health are release gates.
    func swapAuthenticated(anchor:ProtectedAnchorCoordinator,now:()->Int64,hostExitTimeoutMilliseconds:Int)->RootlessInstallOutcome {
        guard let host,transaction==host.binding.transaction,staged.matchesHostBinding(host.binding)
            else{return .needsRecovery}
        do {
            try host.requireHostExit(timeoutMilliseconds:hostExitTimeoutMilliseconds)
            return try anchor.withCurrent(staged.verifiedRelease,now:now()) {
                performSwap(now:now,authorize:{
                    try host.requireHostExit(timeoutMilliseconds:1)
                    guard RegisteredInstanceQuiescence.wait(bundleID:staged.prior.bundle.bundleID) else{throw UpdateError.invalidTransition}
                })
            }
        }catch{return .needsRecovery}
    }

    #if DEBUG
    /// Only the inert fixture suite can bypass authenticated helper setup.
    func swap(now:()->Int64,authorize:()throws->Void,afterExchangeForTest:(()throws->Void)?=nil)->RootlessInstallOutcome {
        guard host==nil else{return .needsRecovery}
        return performSwap(now:now,authorize:authorize,afterExchangeForTest:afterExchangeForTest)
    }
    #endif
    private func performSwap(now:()->Int64,authorize:()throws->Void,afterExchangeForTest:(()throws->Void)?=nil)->RootlessInstallOutcome {
        do {
            try journal.withOperation(expectedTransaction:transaction) { op in
                try authorize()
                try staged.revalidate(now:now())
                let (installed,retained)=try observations()
                try op.beginSwap(installed:installed,retained:retained)
                try authorize()
                try staged.revalidate(now:now())
                try authorize()
                try exchange(installed:installed,retained:retained)
                try afterExchangeForTest?()
                let (new,old)=try observations()
                try op.recordSwap(installed:new,retained:old)
            }
            return .pendingHealth
        } catch {
            // A successful rename, fsync failure, lost result or post-body
            // lease failure may converge here. Never report "no commit" or
            // retry a swap merely because an exception was thrown.
            return .needsRecovery
        }
    }

    func inspect(candidateProcess:CandidateProcessObservation)->RecoveryDecision {
        do {
            let (installed,retained)=try observations()
            return try journal.recover(expectedTransaction:transaction,installed:installed,retained:retained,candidateProcess:candidateProcess)
        } catch {return .manualRecovery}
    }

    /// Trusted coordinator must independently establish candidate exit before
    /// using this path. Test callback checks prior readiness; no external IPC
    /// can call this internal method or supply claimed health.
    #if DEBUG
    func rollbackStoppedCandidate(restorePriorHealth:()throws->Bool)->RootlessInstallOutcome {
        // If the retained signed build is below a trusted minimum, preserve
        // both copies and offer safe manual recovery rather than launch it.
        guard staged.prior.bundle.build>=minimumLaunchableBuild else {return .needsRecovery}
        do {
            try journal.withOperation(expectedTransaction:transaction) { op in
                let (installed,retained)=try observations()
                switch try op.recover(installed:installed,retained:retained,candidateProcess:.knownStopped) {
                case .rollbackRequired:
                    try op.beginRollback(installed:installed,retained:retained,candidateProcess:.knownStopped)
                    try exchange(installed:installed,retained:retained)
                case .restorePriorReadiness: break
                default: throw UpdateError.invalidTransition
                }
                let (old,new)=try observations()
                let ready=try restorePriorHealth()
                try op.recordRollback(installed:old,retained:new,candidateProcess:.knownStopped,priorAuthenticatedReady:ready)
            }
            return .restoredPrior
        } catch {return .needsRecovery}
    }

    #endif

    /// Only a bound LaunchServices instance that was actually observed stopped
    /// can authorize automatic rollback. The restored old app must itself
    /// authenticate readiness before the journal records successful recovery.
    @MainActor
    func restorePriorAfterStoppedCandidate(_ stopped:StoppedBundleProof)->RootlessInstallOutcome {
        guard host != nil,stopped.transaction==transaction,stopped.bundle==staged.candidate.bundle,
              stopped.applicationURL.path==staged.installedAppURL.path,staged.prior.bundle.build>=minimumLaunchableBuild,
              RegisteredInstanceQuiescence.noneAlive(bundleID:staged.prior.bundle.bundleID)
            else{return .needsRecovery}
        do {
            try journal.withOperation(expectedTransaction:transaction){op in
                let (installed,retained)=try observations()
                switch try op.recover(installed:installed,retained:retained,candidateProcess:.knownStopped){
                case .rollbackRequired:
                    try op.beginRollback(installed:installed,retained:retained,candidateProcess:.knownStopped)
                    guard RegisteredInstanceQuiescence.noneAlive(bundleID:staged.prior.bundle.bundleID),stopped.isStillStopped()
                        else{throw UpdateError.invalidTransition}
                    try exchange(installed:installed,retained:retained)
                case .restorePriorReadiness:break
                default:throw UpdateError.invalidTransition
                }
                let pair=try staged.observePair()
                guard pair.installed==staged.prior,pair.retained==staged.candidate else{throw UpdateError.invalidSignature}
            }
            return .priorRestoredPendingHealth
        }catch{return .needsRecovery}
    }

    /// Only callable at the helper branch before it ever attempts candidate
    /// launch. No rollback on unknown swapped/launch outcome.
    @MainActor
    func verifyUnchangedPriorBeforeAnyCandidateLaunch()->RootlessInstallOutcome {
        guard let host,staged.prior.bundle.build>=minimumLaunchableBuild,
              RegisteredInstanceQuiescence.wait(bundleID:staged.prior.bundle.bundleID)
            else{return .needsRecovery}
        do {
            try host.requireHostExit(timeoutMilliseconds:1)
            // This branch runs before ANY candidate launch attempt by this
            // helper. Exact signed observations + a valid journal decide. If
            // the rename happened but its result/recording failed, restore
            // only the verified prior; a mismatched pair remains unknown.
            try journal.withOperation(expectedTransaction:transaction){op in
                let (installed,retained)=try observations()
                switch try op.recover(installed:installed,retained:retained,candidateProcess:.knownStopped){
                case .restorePriorReadiness:break
                case .rollbackRequired:
                    try op.beginRollback(installed:installed,retained:retained,candidateProcess:.knownStopped)
                    guard RegisteredInstanceQuiescence.wait(bundleID:staged.prior.bundle.bundleID),
                          ProgramProcesses.running(staged.installedExecutable(role:.candidate))?.isEmpty==true else{throw UpdateError.invalidTransition}
                    try exchange(installed:installed,retained:retained)
                default:throw UpdateError.invalidTransition
                }
                let pair=try staged.observePair()
                guard pair.installed==staged.prior,pair.retained==staged.candidate,
                      RegisteredInstanceQuiescence.noneAlive(bundleID:staged.prior.bundle.bundleID)
                    else{throw UpdateError.invalidSignature}
            }
            return .priorRestoredPendingHealth
        }catch{return .needsRecovery}
    }

    func confirmRestoredPrior(_ receipt:AuthenticatedCandidateReady,fd:Int32)->RootlessInstallOutcome {
        guard host != nil,staged.prior.bundle.build>=minimumLaunchableBuild else{return .needsRecovery}
        do {
            try journal.withOperation(expectedTransaction:transaction){op in
                let pair=try staged.observePair()
                guard pair.installed==staged.prior,pair.retained==staged.candidate else{throw UpdateError.invalidSignature}
                try receipt.requireCurrent(fd:fd,transaction:transaction,staged:staged,role:.prior)
                try op.recordRollback(installed:Self.recoveryIdentity(pair.installed),retained:Self.recoveryIdentity(pair.retained),
                                      candidateProcess:.knownStopped,priorAuthenticatedReady:true)
            }
            return .restoredPrior
        }catch{return .needsRecovery}
    }

    /// Caller is a trusted coordinator after authenticating the candidate
    /// process and actual readiness, not an untrusted caller boolean.
    #if DEBUG
    func commitAuthenticatedCandidate()->RootlessInstallOutcome {
        guard host==nil else{return .needsRecovery}
        return commitReady(verifyReady:{})
    }
    #endif
    func commitAuthenticatedCandidate(_ receipt:AuthenticatedCandidateReady,fd:Int32)->RootlessInstallOutcome {
        guard host != nil else{return .needsRecovery}
        return commitReady(verifyReady:{try receipt.requireCurrent(fd:fd,transaction:transaction,staged:staged)})
    }
    private func commitReady(verifyReady:()throws->Void)->RootlessInstallOutcome {
        do {
            try journal.withOperation(expectedTransaction:transaction) { op in
                let (installed,retained)=try observations()
                try verifyReady()
                try op.commit(installed:installed,retained:retained,candidateProcess:.authenticatedReady)
            }
            return .committed
        } catch {return .needsRecovery}
    }

    /// Already authenticated terminal outcome only. Keep the durable
    /// journal and retired verified copy; don't risk deleting user data or a
    /// replaced bundle. Failure is non-authoritative cleanup only.
    @MainActor
    func retireTerminalRetainedCopy(installedRole:InstalledBundleRole) {
        guard host != nil,
              NSRunningApplication.runningApplications(withBundleIdentifier:staged.prior.bundle.bundleID)
                .allSatisfy({RegisteredInstanceQuiescence.hasEnded($0) || $0.bundleURL?.standardizedFileURL.path==staged.installedAppURL.path})
            else{return}
        try? journal.withOperation(expectedTransaction:transaction){op in
            let expected:VerqodRecoveryStatus=installedRole == .candidate ? .committed:.restoredPrior
            guard try op.advisoryStatus()==expected else{throw UpdateError.invalidTransition}
            try staged.retireVerifiedTerminalBundle(installedRole:installedRole)
        }
    }

    private func exchange(installed:RecoveryBundleIdentity,retained:RecoveryBundleIdentity)throws {
        let base=staged.installedAppURL.deletingLastPathComponent()
        let destFD=open(base.path,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard destFD>=0 else{throw UpdateError.checkpointUnavailable}
        defer{close(destFD)}
        let stageFD=open(staged.stageDirectory.path,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard stageFD>=0 else{throw UpdateError.checkpointUnavailable}
        defer{close(stageFD)}
        let currentName=staged.installedAppURL.lastPathComponent, candidateName=staged.stagedAppURL.lastPathComponent
        func confirm(_ fd:Int32,_ name:String,_ evidence:RecoveryBundleIdentity)throws {
            var st=stat()
            guard fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)==0,st.st_mode & S_IFMT==S_IFDIR,
                  st.st_uid==geteuid(),UInt64(st.st_dev)==evidence.device,UInt64(st.st_ino)==evidence.inode
                  else{throw UpdateError.invalidSignature}
        }
        guard geteuid()==getuid(),geteuid() != 0,installed.device==retained.device else{throw UpdateError.invalidTransition}
        try confirm(destFD,currentName,installed);try confirm(stageFD,candidateName,retained)
        // Descriptor-relative, same-volume atomic exchange. Same-user path
        // races remain possible: verify actual signed outcome again, retain
        // both and never claim adversarial filesystem immunity.
        guard renameatx_np(destFD,currentName,stageFD,candidateName,UInt32(RENAME_SWAP))==0 else{throw UpdateError.invalidTransition}
        guard fsync(destFD)==0,fsync(stageFD)==0,fcntl(destFD,F_FULLFSYNC)==0,fcntl(stageFD,F_FULLFSYNC)==0
            else{throw UpdateError.checkpointUnavailable}
    }
}
