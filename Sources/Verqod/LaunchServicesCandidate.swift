import Foundation
import AppKit

/// LaunchServices registrations can briefly lag a confirmed kernel exit.
/// Retry a bounded observation, never terminate or ignore another instance.
enum RegisteredInstanceQuiescence {
    static func wait(timeoutMilliseconds:Int,allStopped:()->Bool)->Bool {
        guard (1...2000).contains(timeoutMilliseconds) else{return false}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(timeoutMilliseconds)*1_000_000
        repeat {
            if allStopped(){return true}
            let now=DispatchTime.now().uptimeNanoseconds
            guard now<deadline else{return false}
            Thread.sleep(forTimeInterval:Double(min(50_000_000,deadline-now))/1_000_000_000)
        }while true
    }
    static func wait(bundleID:String)->Bool {
        wait(timeoutMilliseconds:2000){
            NSRunningApplication.runningApplications(withBundleIdentifier:bundleID).allSatisfy{$0.isTerminated}
        }
    }
}

enum InstalledBundleRole {case candidate,prior}

struct StoppedBundleProof {
    let transaction:UUID
    let bundle:VerifiedApplicationBundle
    let applicationURL:URL
    fileprivate init(transaction:UUID,bundle:VerifiedApplicationBundle,applicationURL:URL){
        self.transaction=transaction;self.bundle=bundle;self.applicationURL=applicationURL
    }
}

/// The instance returned by an actual, explicit LaunchServices request for
/// the verified installed bundle. No caller-selected PID or claimed status.
/// A launch timeout means unknown outcome, not permission to roll back.
@MainActor
final class LaunchServicesCandidate {
    let transaction:UUID
    let bundle:VerifiedApplicationBundle
    let applicationURL:URL
    private let app:NSRunningApplication
    private init(transaction:UUID,bundle:VerifiedApplicationBundle,applicationURL:URL,app:NSRunningApplication){
        self.transaction=transaction;self.bundle=bundle;self.applicationURL=applicationURL;self.app=app
    }

    static func launch(staged:StagedUpdateCandidate,transaction:UUID,readinessSocket:String,role:InstalledBundleRole = .candidate) async throws -> LaunchServicesCandidate {
        let pair=try staged.observePair()
        let expected=role == .candidate ? staged.candidate:staged.prior
        let retained=role == .candidate ? staged.prior:staged.candidate
        guard pair.installed==expected,pair.retained==retained,
              !readinessSocket.isEmpty,readinessSocket.utf8.count<104 else{throw UpdateError.invalidTransition}
        return try await launch(at:staged.installedAppURL,bundle:expected.bundle,transaction:transaction,
                                arguments:["--verqod-ready-socket",readinessSocket])
    }

    #if DEBUG
    static func launchFixture(at app:URL,bundle:VerifiedApplicationBundle,transaction:UUID,arguments:[String]) async throws -> LaunchServicesCandidate {
        try await launch(at:app,bundle:bundle,transaction:transaction,arguments:arguments)
    }
    #endif

    private static func launch(at url:URL,bundle:VerifiedApplicationBundle,transaction:UUID,arguments:[String]) async throws -> LaunchServicesCandidate {
        guard NSRunningApplication.runningApplications(withBundleIdentifier:bundle.bundleID).allSatisfy({$0.isTerminated})
            else{throw UpdateError.invalidTransition}
        let config=NSWorkspace.OpenConfiguration()
        config.activates=false
        config.createsNewApplicationInstance=false
        config.allowsRunningApplicationSubstitution=false
        config.arguments=arguments
        let launched:NSRunningApplication = try await withCheckedThrowingContinuation { continuation in
            let latch=LaunchCompletion(continuation)
            NSWorkspace.shared.openApplication(at:url,configuration:config) { app,error in
                DispatchQueue.main.async {
                    if let app,error==nil {latch.finish(.success(app))}
                    else {latch.finish(.failure(UpdateError.invalidTransition))}
                }
            }
            // A late OS callback may still launch the application. The caller
            // must preserve both bundles and require recovery on timeout.
            DispatchQueue.main.asyncAfter(deadline:.now()+60){latch.finish(.failure(UpdateError.invalidTransition))}
        }
        guard let observed=launched.bundleURL,observed.standardizedFileURL.path.utf8.elementsEqual(url.standardizedFileURL.path.utf8),
              launched.bundleIdentifier==bundle.bundleID else{throw UpdateError.invalidSignature}
        return LaunchServicesCandidate(transaction:transaction,bundle:bundle,applicationURL:url,app:launched)
    }
    /// Before readiness authentication require that the actual returned
    /// instance is live; the socket verifier checks PID, audit token, exact
    /// dynamic code hash and executable URL again.
    func livePID(transaction:UUID,staged:StagedUpdateCandidate,role:InstalledBundleRole)throws->pid_t {
        let expected=role == .candidate ? staged.candidate:staged.prior
        guard self.transaction==transaction,bundle==expected.bundle,
              applicationURL.path==staged.installedAppURL.path,
              !app.isTerminated,app.processIdentifier>0 else{throw UpdateError.invalidSignature}
        return app.processIdentifier
    }
    /// Throws from `check` as soon as the launched process has ended, so nobody
    /// waits minutes for a version that crashed. It decides nothing: only
    /// `stoppedProof` permits a rollback.
    func exitWatch()->ProcessExitWatch {ProcessExitWatch(pid:app.processIdentifier)}
    /// A terminated object represents the actual returned application
    /// instance, not a new process that happens to reuse a numeric PID.
    /// Also refuse rollback while any other registered instance remains.
    func stoppedProof(timeoutMilliseconds:Int) async -> StoppedBundleProof? {
        guard await waitUntilStopped(timeoutMilliseconds:timeoutMilliseconds) else{return nil}
        return StoppedBundleProof(transaction:transaction,bundle:bundle,applicationURL:applicationURL)
    }
    func waitUntilStopped(timeoutMilliseconds:Int) async -> Bool {
        guard (1...30_000).contains(timeoutMilliseconds) else{return false}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(timeoutMilliseconds)*1_000_000
        repeat {
            if Task.isCancelled{return false}
            if app.isTerminated && NSRunningApplication.runningApplications(withBundleIdentifier:bundle.bundleID).allSatisfy({$0.isTerminated}) {
                return true
            }
            let now=DispatchTime.now().uptimeNanoseconds
            if now>=deadline{return false}
            do {try await Task.sleep(nanoseconds:min(50_000_000,deadline-now))}
            catch{return false}
        }while true
    }
}

/// Kernel notice of a process's end. It also works while the main thread is
/// blocked, when `NSRunningApplication` does not update.
final class ProcessExitWatch {
    private let queue:Int32
    private var ended=false
    init(pid:pid_t) {
        queue=kqueue()
        guard queue>=0 else{return}
        _=fcntl(queue,F_SETFD,FD_CLOEXEC)
        var event=Darwin.kevent(ident:UInt(max(pid,0)),filter:Int16(EVFILT_PROC),flags:UInt16(EV_ADD|EV_ONESHOT),fflags:UInt32(NOTE_EXIT),data:0,udata:nil)
        // Without a watch the ordinary time limit still applies.
        if pid<=0 || kevent(queue,&event,1,nil,0,nil) != 0 {ended=pid<=0 || errno==ESRCH}
    }
    deinit{if queue>=0{close(queue)}}
    func check()throws {
        if !ended,queue>=0 {
            var event=Darwin.kevent(),now=timespec()
            ended=kevent(queue,nil,0,&event,1,&now)==1
        }
        if ended{throw UpdateError.invalidTransition}
    }
}

/// Main-actor latch: never resume the awaiting helper twice if LaunchServices
/// replies after the bounded wait. Timeout does NOT cancel/kill an app launch.
@MainActor
private final class LaunchCompletion {
    private var continuation:CheckedContinuation<NSRunningApplication,Error>?
    init(_ continuation:CheckedContinuation<NSRunningApplication,Error>){self.continuation=continuation}
    func finish(_ result:Result<NSRunningApplication,Error>){
        guard let continuation else{return}
        self.continuation=nil
        continuation.resume(with:result)
    }
}
