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
        wait(timeoutMilliseconds:2000){noneAlive(bundleID:bundleID)}
    }
    static func noneAlive(bundleID:String)->Bool {
        NSRunningApplication.runningApplications(withBundleIdentifier:bundleID).allSatisfy(hasEnded)
    }
    /// LaunchServices counts the update helper as part of the app. It can keep
    /// an app that has ended as "quitting" until the helper is gone as well, so
    /// an entry whose process no longer exists has ended too.
    static func hasEnded(_ app:NSRunningApplication)->Bool {
        if app.isTerminated{return true}
        let pid=app.processIdentifier
        return pid>0 && kill(pid,0) != 0 && errno==ESRCH
    }
}

/// Processes that run one exact program file. The kernel answers,
/// so it also sees a process that LaunchServices does not know or has forgotten.
enum ProgramProcesses {
    /// Nil when the list can't be read; that is no proof of anything.
    static func running(_ program:URL)->[pid_t]? {
        // Compares the file itself: the same file can have several paths.
        var file=stat()
        guard stat(program.path,&file)==0 else{return nil}
        let count=proc_listpids(UInt32(PROC_ALL_PIDS),0,nil,0)
        guard count>0 else{return nil}
        // Room for processes that start between the two calls.
        var pids=[pid_t](repeating:0,count:Int(count)/MemoryLayout<pid_t>.size+256)
        let filled=proc_listpids(UInt32(PROC_ALL_PIDS),0,&pids,Int32(pids.count*MemoryLayout<pid_t>.size))
        guard filled>0,Int(filled)<pids.count*MemoryLayout<pid_t>.size else{return nil}
        var buffer=[CChar](repeating:0,count:4*Int(MAXPATHLEN))
        return pids.prefix(Int(filled)/MemoryLayout<pid_t>.size).filter{pid in
            guard pid>0,proc_pidpath(pid,&buffer,UInt32(buffer.count))>0 else{return false}
            // The name first, so that programs elsewhere are never touched:
            // one on a stalled network disk would block here.
            guard (String(cString:buffer) as NSString).lastPathComponent.caseInsensitiveCompare(program.lastPathComponent) == .orderedSame else{return false}
            var node=stat()
            return stat(buffer,&node)==0 &&
                node.st_dev==file.st_dev && node.st_ino==file.st_ino
        }
    }
}

enum InstalledBundleRole {case candidate,prior}

struct StoppedBundleProof {
    let transaction:UUID
    let bundle:VerifiedApplicationBundle
    let applicationURL:URL
    private let program:URL
    fileprivate init(transaction:UUID,bundle:VerifiedApplicationBundle,applicationURL:URL,program:URL){
        self.transaction=transaction;self.bundle=bundle;self.applicationURL=applicationURL;self.program=program
    }
    /// Verifying two large apps takes time, so ask again right before replacing.
    func isStillStopped()->Bool {ProgramProcesses.running(program)?.isEmpty==true}
}

/// The instance returned by an actual, explicit LaunchServices request for
/// the verified installed bundle. No caller-selected PID or claimed status.
/// A launch timeout means unknown outcome, not permission to roll back. An
/// answer is different: LaunchServices either refused to start the app, or the
/// app started and has already ended, as one that crashes at once does. Both
/// are a launch without a live instance, and `stoppedProof` checks them.
@MainActor
final class LaunchServicesCandidate {
    let transaction:UUID
    let bundle:VerifiedApplicationBundle
    let applicationURL:URL
    /// Nil when LaunchServices answered that it did not start the app.
    private let app:NSRunningApplication?
    /// The kernel's word that the launched process has ended; see
    /// `RegisteredInstanceQuiescence.hasEnded` for why LaunchServices is not enough.
    private let exit:ProcessExitWatch
    private let program:URL
    private init(transaction:UUID,bundle:VerifiedApplicationBundle,applicationURL:URL,program:URL,app:NSRunningApplication?,exit:ProcessExitWatch){
        self.exit=exit
        self.transaction=transaction;self.bundle=bundle;self.applicationURL=applicationURL;self.program=program;self.app=app
    }

    static func launch(staged:StagedUpdateCandidate,transaction:UUID,readinessSocket:String,role:InstalledBundleRole = .candidate) async throws -> LaunchServicesCandidate {
        let pair=try staged.observePair()
        let expected=role == .candidate ? staged.candidate:staged.prior
        let retained=role == .candidate ? staged.prior:staged.candidate
        guard pair.installed==expected,pair.retained==retained,
              !readinessSocket.isEmpty,readinessSocket.utf8.count<104 else{throw UpdateError.invalidTransition}
        return try await launch(at:staged.installedAppURL,program:staged.installedExecutable(role:role),bundle:expected.bundle,transaction:transaction,
                                arguments:["--verqod-ready-socket",readinessSocket])
    }

    #if DEBUG
    /// An instance that LaunchServices keeps listing, with a process of its own.
    init(fixture app:NSRunningApplication,exit:ProcessExitWatch,bundle:VerifiedApplicationBundle,program:URL) {
        transaction=UUID();self.bundle=bundle;applicationURL=program;self.app=app;self.exit=exit;self.program=program
    }
    static func launchFixture(at app:URL,program:URL?=nil,bundle:VerifiedApplicationBundle,transaction:UUID,arguments:[String]) async throws -> LaunchServicesCandidate {
        try await launch(at:app,program:program ?? Bundle(url:app)?.executableURL ?? app,bundle:bundle,transaction:transaction,arguments:arguments)
    }
    #endif

    private static func launch(at url:URL,program:URL,bundle:VerifiedApplicationBundle,transaction:UUID,arguments:[String]) async throws -> LaunchServicesCandidate {
        guard RegisteredInstanceQuiescence.noneAlive(bundleID:bundle.bundleID) else{throw UpdateError.invalidTransition}
        let config=NSWorkspace.OpenConfiguration()
        config.activates=false
        config.createsNewApplicationInstance=false
        config.allowsRunningApplicationSubstitution=false
        config.arguments=arguments
        let launched:NSRunningApplication? = try await withCheckedThrowingContinuation { continuation in
            let latch=LaunchCompletion(continuation)
            NSWorkspace.shared.openApplication(at:url,configuration:config) { app,error in
                DispatchQueue.main.async {
                    latch.finish(.success(error==nil ? app:nil))
                }
            }
            // A late OS callback may still launch the application. The caller
            // must preserve both bundles and require recovery on timeout.
            DispatchQueue.main.asyncAfter(deadline:.now()+60){latch.finish(.failure(UpdateError.invalidTransition))}
        }
        let exit=ProcessExitWatch(pid:launched?.processIdentifier ?? -1)
        if let launched {
            let isExpected=launched.bundleURL?.standardizedFileURL.path==url.standardizedFileURL.path && launched.bundleIdentifier==bundle.bundleID
            // An app that has already ended comes back without address and
            // identifier. A live one must be exactly the app that was asked for.
            guard isExpected || launched.isTerminated || exit.hasEnded else{throw UpdateError.invalidSignature}
        }
        return LaunchServicesCandidate(transaction:transaction,bundle:bundle,applicationURL:url,program:program,app:launched,exit:exit)
    }
    /// Before readiness authentication require that the actual returned
    /// instance is live; the socket verifier checks PID, audit token, exact
    /// dynamic code hash and executable URL again.
    func livePID(transaction:UUID,staged:StagedUpdateCandidate,role:InstalledBundleRole)throws->pid_t {
        let expected=role == .candidate ? staged.candidate:staged.prior
        guard self.transaction==transaction,bundle==expected.bundle,
              applicationURL.path==staged.installedAppURL.path,
              let app,!app.isTerminated,app.processIdentifier>0 else{throw UpdateError.invalidSignature}
        return app.processIdentifier
    }
    /// Throws from `check` as soon as the launched process has ended, so nobody
    /// waits minutes for a version that crashed. It decides nothing: only
    /// `stoppedProof` permits a rollback.
    func exitWatch()->ProcessExitWatch {exit}
    /// The watch and a terminated object both stand for the actual returned
    /// instance, not for a new process that happens to reuse a numeric PID.
    /// Also refuse rollback while any other registered instance remains, or
    /// while the kernel still sees a process of the installed program.
    func stoppedProof(timeoutMilliseconds:Int) async -> StoppedBundleProof? {
        guard await waitUntilStopped(timeoutMilliseconds:timeoutMilliseconds) else{return nil}
        return StoppedBundleProof(transaction:transaction,bundle:bundle,applicationURL:applicationURL,program:program)
    }
    static let quietNanoseconds:UInt64=2_000_000_000
    func waitUntilStopped(timeoutMilliseconds:Int) async -> Bool {
        guard (1...30_000).contains(timeoutMilliseconds) else{return false}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(timeoutMilliseconds)*1_000_000
        var quietSince:UInt64?
        repeat {
            if Task.isCancelled{return false}
            let now=DispatchTime.now().uptimeNanoseconds
            if app?.isTerminated ?? true || exit.hasEnded,RegisteredInstanceQuiescence.noneAlive(bundleID:bundle.bundleID),
               ProgramProcesses.running(program)?.isEmpty==true {
                // The version may be starting itself again, so the quiet has to last.
                if now-(quietSince ?? now)>=Self.quietNanoseconds{return true}
                quietSince=quietSince ?? now
            }else{quietSince=nil}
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
    var hasEnded:Bool {
        if !ended,queue>=0 {
            var event=Darwin.kevent(),now=timespec()
            ended=kevent(queue,nil,0,&event,1,&now)==1 && event.fflags&UInt32(NOTE_EXIT) != 0
        }
        return ended
    }
    func check()throws {if hasEnded{throw UpdateError.invalidTransition}}
}

/// Main-actor latch: never resume the awaiting helper twice if LaunchServices
/// replies after the bounded wait. Timeout does NOT cancel/kill an app launch.
@MainActor
private final class LaunchCompletion {
    private var continuation:CheckedContinuation<NSRunningApplication?,Error>?
    init(_ continuation:CheckedContinuation<NSRunningApplication?,Error>){self.continuation=continuation}
    func finish(_ result:Result<NSRunningApplication?,Error>){
        guard let continuation else{return}
        self.continuation=nil
        continuation.resume(with:result)
    }
}
