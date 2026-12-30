import Foundation
import Darwin
import Security
import CryptoKit

/// Kernel identity evidence for this connected local socket. Internal
/// prototype: caller's requirement and exact expected codeID must ultimately
/// come from verified signed artifact policy, not network or IPC input.
struct SocketPeerProof {
    let pid: pid_t
    private let token: Data
    private let requirement: String
    private let codeID: String
    private let expectedExecutable:URL?

    static func verify(fd: Int32, expectedPID: pid_t, requirement: String, codeID: String,expectedExecutable:URL?=nil) throws -> Self {
        guard codeID.utf8.count == 40, codeID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw UpdateError.invalidConfiguration }
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else { throw UpdateError.invalidSignature }
        var audit = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &audit, &length) == 0,
              Int(length) == MemoryLayout<audit_token_t>.size,
              audit_token_to_euid(audit) == uid, expectedPID > 0, audit_token_to_pid(audit) == expectedPID else { throw UpdateError.invalidSignature }
        let token = withUnsafeBytes(of: &audit) { Data($0) }
        var req: SecRequirement?, guest: SecCode?, staticCode: SecStaticCode?, info: CFDictionary?
        // Require the exact observed code hash in the dynamic requirement too;
        // the separate static check is additional evidence, not the only bind.
        let boundRequirement = "(\(requirement)) and cdhash H\"\(codeID)\""
        guard SecRequirementCreateWithString(boundRequirement as CFString, [], &req) == errSecSuccess, let req,
              SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: token] as CFDictionary, [], &guest) == errSecSuccess, let guest,
              SecCodeCheckValidity(guest, [], req) == errSecSuccess,
              SecCodeCopyStaticCode(guest, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let values = info as? [String: Any], let hash = values[kSecCodeInfoUnique as String] as? Data,
              hash.count == 20, hash.map({ String(format: "%02x", $0) }).joined() == codeID else { throw UpdateError.invalidSignature }
        if let expectedExecutable {
            guard let actual=values[kSecCodeInfoMainExecutable as String] as? URL,
                  actual.standardizedFileURL.path.utf8.elementsEqual(expectedExecutable.standardizedFileURL.path.utf8)
                else{throw UpdateError.invalidSignature}
        }
        return Self(pid:expectedPID,token:token,requirement:requirement,codeID:codeID,expectedExecutable:expectedExecutable)
    }
    /// macOS may start either half of a universal app. Both were verified, and
    /// the proof is then bound to the one that really runs.
    static func verify(fd:Int32,expectedPID:pid_t,requirement:String,bundle:VerifiedApplicationBundle,expectedExecutable:URL)throws->Self {
        for codeID in bundle.sliceCodeIDs.values.sorted() {
            if let proof=try? verify(fd:fd,expectedPID:expectedPID,requirement:requirement,codeID:codeID,expectedExecutable:expectedExecutable){return proof}
        }
        throw UpdateError.invalidSignature
    }
    /// Candidate failure reporting accepts only an actual hardened, same-team
    /// helper process. Its old code hash need not be equal to the replacement
    /// helper's pin; the kernel audit token binds the observed dynamic hash.
    static func verifyOfficialHelper(fd:Int32,teamID:String,helperIdentifier:String)throws->Self {
        let official=try OfficialIdentity(teamID:teamID,bundleID:helperIdentifier)
        var uid:uid_t=0,gid:gid_t=0,audit=audit_token_t()
        var length=socklen_t(MemoryLayout<audit_token_t>.size)
        guard getpeereid(fd,&uid,&gid)==0,uid==getuid(),
            getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&audit,&length)==0,
            length==socklen_t(MemoryLayout<audit_token_t>.size),
            audit_token_to_euid(audit)==uid,audit_token_to_pid(audit)>0 else{throw UpdateError.invalidSignature}
        let token=withUnsafeBytes(of:&audit){Data($0)}
        var req:SecRequirement?,guest:SecCode?,staticCode:SecStaticCode?,info:CFDictionary?
        guard SecRequirementCreateWithString(official.requirement as CFString,[],&req)==errSecSuccess,let req,
              SecCodeCopyGuestWithAttributes(nil,[kSecGuestAttributeAudit:token] as CFDictionary,[],&guest)==errSecSuccess,let guest,
              SecCodeCheckValidity(guest,[],req)==errSecSuccess,
              SecCodeCopyStaticCode(guest,[],&staticCode)==errSecSuccess,let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let values=info as? [String:Any],
              let flags=(values[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
              flags & SecCodeSignatureFlags.runtime.rawValue != 0,
              let hash=values[kSecCodeInfoUnique as String] as? Data,hash.count==20
        else{throw UpdateError.invalidSignature}
        let proof=try verify(fd:fd,expectedPID:audit_token_to_pid(audit),requirement:official.requirement,
            codeID:hash.map{String(format:"%02x",$0)}.joined())
        guard proof.token==token else{throw UpdateError.invalidSignature}
        return proof
    }
    /// Helper-side proof: the actual peer must be the configured official
    /// host, whose sealed Info.plist pins this exact helper. The helper obtains
    /// its own codeID internally; do not take it from network/IPC. No secret
    /// is released based on PID, socket ownership or HMAC possession alone.
    static func verifyPinnedHost(fd:Int32,expectedPID:pid_t,teamID:String,hostIdentifier:String,helperCodeID:String)throws->PinnedHostProof {
        guard helperCodeID.utf8.count==40,
              helperCodeID.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}) else{
            throw UpdateError.invalidConfiguration
        }
        let official=try OfficialIdentity(teamID:teamID,bundleID:hostIdentifier)
        var uid:uid_t=0,gid:gid_t=0,audit=audit_token_t()
        var length=socklen_t(MemoryLayout<audit_token_t>.size)
        guard getpeereid(fd,&uid,&gid)==0,uid==getuid(),
              getsockopt(fd,SOL_LOCAL,LOCAL_PEERTOKEN,&audit,&length)==0,Int(length)==MemoryLayout<audit_token_t>.size,
              expectedPID>0,audit_token_to_pid(audit)==expectedPID,audit_token_to_euid(audit)==uid else{
            throw UpdateError.invalidSignature
        }
        let token=withUnsafeBytes(of:&audit){Data($0)}
        var guest:SecCode?,staticCode:SecStaticCode?,info:CFDictionary?,req:SecRequirement?
        guard SecRequirementCreateWithString(official.requirement as CFString,[],&req)==errSecSuccess,let req,
              SecCodeCopyGuestWithAttributes(nil,[kSecGuestAttributeAudit:token] as CFDictionary,[],&guest)==errSecSuccess,let guest,
              SecCodeCheckValidity(guest,[],req)==errSecSuccess,
              SecCodeCopyStaticCode(guest,[],&staticCode)==errSecSuccess,let staticCode,
              SecStaticCodeCheckValidity(staticCode,SecCSFlags(rawValue:kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSRestrictSymlinks | kSecCSRestrictSidebandData),req)==errSecSuccess,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let values=info as? [String:Any],
              values[kSecCodeInfoTeamIdentifier as String] as? String==teamID,
              values[kSecCodeInfoIdentifier as String] as? String==hostIdentifier,
              let flags=(values[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
              flags & SecCodeSignatureFlags.runtime.rawValue != 0,
              let plist=values[kSecCodeInfoPList as String] as? [String:Any],
              HelperPin.names(helperCodeID,in:plist[HelperPin.field]),
              plist["CFBundlePackageType"] as? String=="APPL",
              let executable=values[kSecCodeInfoMainExecutable as String] as? URL,
              plist["CFBundleExecutable"] as? String==executable.lastPathComponent,
              let hash=values[kSecCodeInfoUnique as String] as? Data,hash.count==20 else {throw UpdateError.invalidSignature}
        if let raw=values[kSecCodeInfoEntitlementsDict as String] {
            guard let entitlements=raw as? [String:Any],
                  entitlements["com.apple.security.get-task-allow"]==nil,entitlements["get-task-allow"]==nil,
                  entitlements["com.apple.security.cs.disable-library-validation"]==nil,
                  entitlements["com.apple.security.cs.allow-unsigned-executable-memory"]==nil,
                  entitlements["com.apple.security.cs.disable-executable-page-protection"]==nil,
                  entitlements["com.apple.security.cs.allow-jit"]==nil,
                  entitlements["com.apple.security.cs.allow-dyld-environment-variables"]==nil else{
                throw UpdateError.invalidSignature
            }
        } else if let encoded=values[kSecCodeInfoEntitlements as String] {
            guard let data=encoded as? Data,data.isEmpty else{throw UpdateError.invalidSignature}
        }
        let macOS=executable.deletingLastPathComponent()
        let contents=macOS.deletingLastPathComponent()
        let app=contents.deletingLastPathComponent().standardizedFileURL
        guard macOS.lastPathComponent=="MacOS",contents.lastPathComponent=="Contents",
              app.pathExtension=="app",app.path==app.resolvingSymlinksInPath().standardizedFileURL.path
            else{throw UpdateError.invalidSignature}
        var before=stat(),after=stat()
        guard lstat(app.path,&before)==0,before.st_mode&S_IFMT==S_IFDIR,before.st_uid==geteuid()
            else{throw UpdateError.invalidSignature}
        let codeID=hash.map{String(format:"%02x",$0)}.joined()
        let proof=try verify(fd:fd,expectedPID:expectedPID,requirement:official.requirement,codeID:codeID)
        guard proof.token==token,lstat(app.path,&after)==0,after.st_mode&S_IFMT==S_IFDIR,
              before.st_dev==after.st_dev,before.st_ino==after.st_ino,before.st_uid==after.st_uid
            else{throw UpdateError.invalidSignature}
        return PinnedHostProof(peer:proof,application:app,codeID:codeID,device:UInt64(before.st_dev),inode:UInt64(before.st_ino))
    }
    fileprivate func stillMatches(_ fd: Int32) throws {
        let current = try Self.verify(fd: fd, expectedPID: pid, requirement:requirement,codeID:codeID,expectedExecutable:expectedExecutable)
        guard current.token == token else { throw UpdateError.invalidSignature }
    }
}

/// Only live official host verification against its sealed helper pin can
/// construct this proof. A generic/ad-hoc peer cannot authorize helper work.
struct PinnedHostProof {
    fileprivate let peer:SocketPeerProof
    let application:URL
    let codeID:String
    let device:UInt64
    let inode:UInt64
    fileprivate init(peer:SocketPeerProof,application:URL,codeID:String,device:UInt64,inode:UInt64){
        self.peer=peer;self.application=application;self.codeID=codeID;self.device=device;self.inode=inode
    }
    /// Check exact live pinned host and that the authenticated connection has
    /// not been closed/cancelled while awaiting explicit local consent.
    func requireLiveConnection(_ fd:Int32)throws {
        try peer.stillMatches(fd)
        var byte:UInt8=0
        let n=Darwin.recv(fd,&byte,1,MSG_PEEK|MSG_DONTWAIT)
        guard n<0 && (errno==EAGAIN || errno==EWOULDBLOCK) else{throw UpdateError.invalidTransition}
    }
}

/// Immutable binding from kernel-observed signed host + exact release transcript.
struct HostInstallBinding:Equatable {
    let transaction:UUID
    let releaseDigest:Data
    let application:URL
    let priorCodeID:String
    let device:UInt64
    let inode:UInt64
    fileprivate init(transaction:UUID,releaseDigest:Data,application:URL,priorCodeID:String,device:UInt64,inode:UInt64){
        self.transaction=transaction;self.releaseDigest=releaseDigest;self.application=application
        self.priorCodeID=priorCodeID;self.device=device;self.inode=inode
    }
    #if DEBUG
    static func fixture(transaction:UUID,releaseDigest:Data,application:URL,priorCodeID:String,device:UInt64,inode:UInt64)->Self{
        .init(transaction:transaction,releaseDigest:releaseDigest,application:application,priorCodeID:priorCodeID,device:device,inode:inode)
    }
    #endif
}

/// Acknowledgement of a pinned host and negotiated synthetic/verified binding.
/// This is not user consent or proof the installed app has exited.
struct AuthenticatedPinnedHost {
    let binding:HostInstallBinding
    private let exitWatch:KernelPeerExitWatch
    fileprivate init(transaction:UUID,releaseDigest:Data,host:PinnedHostProof,exitWatch:KernelPeerExitWatch){
        binding=HostInstallBinding(transaction:transaction,releaseDigest:releaseDigest,application:host.application,
                                   priorCodeID:host.codeID,device:host.device,inode:host.inode)
        self.exitWatch=exitWatch
    }
    /// Never infer that the old process stopped from a broken socket or PID
    /// absence. Use the pre-registered kernel observation of its actual exit.
    func requireHostExit(timeoutMilliseconds:Int)throws {
        guard try exitWatch.waitForExit(timeoutMilliseconds:timeoutMilliseconds)
            else{throw UpdateError.invalidTransition}
    }
}

/// Watch the actual live peer, not a PID queried after it may have been reused.
/// Registration is bracketed by the audit-token and code-identity checks.
final class KernelPeerExitWatch {
    private let queue:Int32
    private let pid:pid_t
    private let lock=NSLock()
    private var exited=false
    private init(queue:Int32,pid:pid_t){self.queue=queue;self.pid=pid}
    deinit{close(queue)}
    fileprivate static func observe(fd:Int32,peer:SocketPeerProof)throws->KernelPeerExitWatch {
        try peer.stillMatches(fd)
        let queue=kqueue()
        guard queue>=0 else{throw UpdateError.invalidTransition}
        var keep=false
        defer{if !keep{close(queue)}}
        guard fcntl(queue,F_SETFD,FD_CLOEXEC)==0 else{throw UpdateError.invalidTransition}
        var change=kevent(ident:UInt(peer.pid),filter:Int16(EVFILT_PROC),
                          flags:UInt16(EV_ADD|EV_ENABLE|EV_ONESHOT),fflags:UInt32(NOTE_EXIT),
                          data:0,udata:nil)
        guard kevent(queue,&change,1,nil,0,nil)==0 else{throw UpdateError.invalidTransition}
        try peer.stillMatches(fd)
        keep=true
        return KernelPeerExitWatch(queue:queue,pid:peer.pid)
    }
    #if DEBUG
    static func observeFixture(fd:Int32,peer:SocketPeerProof)throws->KernelPeerExitWatch {
        try observe(fd:fd,peer:peer)
    }
    #endif
    func waitForExit(timeoutMilliseconds:Int)throws->Bool {
        guard (1...30_000).contains(timeoutMilliseconds) else{throw UpdateError.invalidConfiguration}
        lock.lock();defer{lock.unlock()}
        if exited{return true}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(timeoutMilliseconds)*1_000_000
        while true {
            let now=DispatchTime.now().uptimeNanoseconds
            guard now<deadline else{return false}
            let remaining=deadline-now
            var timeout=timespec(tv_sec:Int(remaining/1_000_000_000),tv_nsec:Int(remaining%1_000_000_000))
            var event=kevent()
            let count=kevent(queue,nil,0,&event,1,&timeout)
            if count<0 && errno==EINTR{continue}
            if count==0{return false}
            guard count==1,event.ident==UInt(pid),event.filter==Int16(EVFILT_PROC),
                  event.flags&UInt16(EV_ERROR)==0,event.fflags&UInt32(NOTE_EXIT) != 0
                else{throw UpdateError.invalidTransition}
            exited=true;return true
        }
    }
}

private enum PeerTranscript {
    static let response=Data("NativeMacUpdater/peer/v2\u{0}".utf8)
    static let confirmation=Data("NativeMacUpdater/host-confirm/v2\u{0}".utf8)
    static let ready=Data("NativeMacUpdater/helper-ready/v2\u{0}".utf8)
    static func nonce()throws->Data {
        var data=Data(count:32)
        guard data.withUnsafeMutableBytes({SecRandomCopyBytes(kSecRandomDefault,32,$0.baseAddress!)})==errSecSuccess
            else{throw UpdateError.invalidConfiguration}
        return data
    }
}

/// One-use challenge. Secret is a randomly generated 32-byte launch
/// capability delivered to the known fixture child over its inherited pipe.
/// No real secret, production code, vault key, or persistent authentication.
/// Code check alone is not enough because an unauthenticated peer could exec.
final class PeerChallenge {
    private let wire: Data
    private let lock = NSLock()
    private var used = false
    init(transaction: UUID, releaseDigest: Data) throws {
        guard releaseDigest.count == 32 else { throw UpdateError.invalidConfiguration }
        let nonce=try PeerTranscript.nonce()
        var value = transaction.uuid
        let tx = withUnsafeBytes(of: &value) { Data($0) }
        wire = nonce + tx + releaseDigest
    }
    #if DEBUG
    func authenticate(fd:Int32,secret:Data,peer:SocketPeerProof)throws {
        try authenticate(fd:fd,secret:secret,peer:peer,beforeConfirmation:{})
    }
    #endif
    /// Actual host must seal and explicitly authorize the handoff here,
    /// after helper identity/HMAC, before any authorizing confirmation leaves.
    func authenticate(fd:Int32,secret:Data,peer:SocketPeerProof,readyTimeoutMilliseconds:Int=2000,wireTimeoutMilliseconds:Int=2000,beforeConfirmation:()throws->Void)throws {
        lock.lock()
        guard !used else { lock.unlock(); throw UpdateError.invalidTransition }
        used = true
        lock.unlock()
        guard secret.count == 32,(2000...UpdateTiming.longestMilliseconds).contains(readyTimeoutMilliseconds),(2000...10_000).contains(wireTimeoutMilliseconds) else { throw UpdateError.invalidConfiguration }
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(wireTimeoutMilliseconds)*1_000_000
        try peer.stillMatches(fd)
        try PeerWireIO.configure(fd)
        try PeerWireIO.sendAll(fd,wire,deadline:deadline)
        let received=try PeerWireIO.receiveAll(fd,count:64,deadline:deadline)
        let nonce=Data(received.prefix(32)),auth=Data(received.suffix(32))
        let key=SymmetricKey(data:secret)
        guard HMAC<SHA256>.isValidAuthenticationCode(auth,authenticating:PeerTranscript.response+wire+nonce,using:key)
            else{throw UpdateError.invalidSignature}
        try peer.stillMatches(fd)
        try beforeConfirmation()
        try peer.stillMatches(fd)
        try PeerWireIO.checkDeadline(deadline)
        let proof=Data(HMAC<SHA256>.authenticationCode(for:PeerTranscript.confirmation+wire+received,using:key))
        try PeerWireIO.sendAll(fd,proof,deadline:deadline)
        // A successful write is NOT an authenticated helper's acknowledgement.
        let readyDeadline=DispatchTime.now().uptimeNanoseconds+UInt64(readyTimeoutMilliseconds)*1_000_000
        let ready=try PeerWireIO.receiveAll(fd,count:32,deadline:readyDeadline)
        guard HMAC<SHA256>.isValidAuthenticationCode(ready,authenticating:PeerTranscript.ready+wire+received+proof,using:key)
            else{throw UpdateError.invalidSignature}
        try peer.stillMatches(fd)
        try PeerWireIO.checkDeadline(readyDeadline)
    }
}

private enum PeerWireIO {
    static func configure(_ fd:Int32)throws {
        // These dedicated one-shot connections remain nonblocking. Do not
        // use shared descriptors or rely solely on MSG_DONTWAIT semantics.
        let flags=fcntl(fd,F_GETFL)
        var one:Int32=1
        guard flags>=0,fcntl(fd,F_SETFL,flags|O_NONBLOCK)==0,
              setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,socklen_t(MemoryLayout<Int32>.size))==0
            else{throw UpdateError.invalidTransition}
    }
    static func checkDeadline(_ deadline:UInt64)throws {
        guard DispatchTime.now().uptimeNanoseconds<deadline else{throw UpdateError.invalidTransition}
    }
    private static func waitIO(_ fd: Int32, event: Int16, deadline: UInt64) throws {
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { throw UpdateError.invalidTransition }
            let ms = (deadline-now+999_999)/1_000_000
            var p = pollfd(fd: fd, events: event, revents: 0)
            let status = Darwin.poll(&p, 1, Int32(min(ms, UInt64(Int32.max))))
            if status < 0 && errno == EINTR { continue }
            guard status == 1, p.revents & event != 0 else { throw UpdateError.invalidTransition }
            return
        }
    }
    static func sendAll(_ fd: Int32, _ bytes: Data, deadline: UInt64) throws {
        try bytes.withUnsafeBytes { p in
            guard let base = p.baseAddress else { throw UpdateError.invalidTransition }
            var offset = 0
            while offset < p.count {
                try waitIO(fd, event: Int16(POLLOUT), deadline: deadline)
                let n = Darwin.send(fd, base.advanced(by: offset), p.count-offset, MSG_DONTWAIT)
                if n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
                guard n > 0 else { throw UpdateError.invalidTransition }
                offset += n
            }
        }
        guard DispatchTime.now().uptimeNanoseconds < deadline else { throw UpdateError.invalidTransition }
    }
    static func receiveAll(_ fd: Int32, count: Int, deadline: UInt64) throws -> Data {
        var out = Data(count: count)
        try out.withUnsafeMutableBytes { p in
            guard let base = p.baseAddress else { throw UpdateError.invalidTransition }
            var offset = 0
            while offset < p.count {
                try waitIO(fd, event: Int16(POLLIN), deadline: deadline)
                let n = Darwin.recv(fd, base.advanced(by: offset), p.count-offset, MSG_DONTWAIT)
                if n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
                guard n > 0 else { throw UpdateError.invalidTransition }
                offset += n
            }
        }
        guard DispatchTime.now().uptimeNanoseconds < deadline else { throw UpdateError.invalidTransition }
        return out
    }
}

/// Helper-side one-shot challenge response. Both transaction and digest must
/// have been independently bound to the verified signed release by the caller.
/// The peer passed here must be obtained via verifyPinnedHost in the actual
/// helper, not from a caller's claims. This is a handshake, not install consent.
final class PeerResponse {
    private let expectedBinding: Data
    private let transaction:UUID
    private let releaseDigest:Data
    private let lock=NSLock()
    private var used=false

    init(transaction:UUID,releaseDigest:Data)throws {
        guard releaseDigest.count==32 else{throw UpdateError.invalidConfiguration}
        self.transaction=transaction;self.releaseDigest=releaseDigest
        var value=transaction.uuid
        expectedBinding=withUnsafeBytes(of:&value){Data($0)}+releaseDigest
    }

    func authenticate(fd:Int32,secret:Data,peer:PinnedHostProof,readyTimeoutMilliseconds:Int=2000,wireTimeoutMilliseconds:Int=10_000,
                      beforeReady:(AuthenticatedPinnedHost)throws->Void={_ in})throws->AuthenticatedPinnedHost {
        let watch=try KernelPeerExitWatch.observe(fd:fd,peer:peer.peer)
        let proof=AuthenticatedPinnedHost(transaction:transaction,releaseDigest:releaseDigest,host:peer,exitWatch:watch)
        // The authenticated binding becomes visible to the preparation
        // callback only after the actual host confirms the fresh capability.
        try exchange(fd:fd,secret:secret,peer:peer.peer,readyTimeoutMilliseconds:readyTimeoutMilliseconds,wireTimeoutMilliseconds:wireTimeoutMilliseconds,beforeReady:{try beforeReady(proof)})
        return proof
    }

    #if DEBUG
    /// Protocol interoperability with harmless ad-hoc C fixtures only.
    /// A Release build cannot use this to create an authenticated host proof.
    func authenticateFixture(fd:Int32,secret:Data,peer:SocketPeerProof,beforeReady:()throws->Void={})throws {
        try exchange(fd:fd,secret:secret,peer:peer,readyTimeoutMilliseconds:2000,wireTimeoutMilliseconds:2000,beforeReady:beforeReady)
    }
    #endif

    private func exchange(fd:Int32,secret:Data,peer:SocketPeerProof,readyTimeoutMilliseconds:Int,wireTimeoutMilliseconds:Int,beforeReady:()throws->Void)throws {
        lock.lock()
        guard !used else{lock.unlock();throw UpdateError.invalidTransition}
        used=true
        lock.unlock()
        guard secret.count==32,(2000...UpdateTiming.longestMilliseconds).contains(readyTimeoutMilliseconds),(2000...10_000).contains(wireTimeoutMilliseconds) else{throw UpdateError.invalidConfiguration}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(wireTimeoutMilliseconds)*1_000_000
        try peer.stillMatches(fd)
        try PeerWireIO.configure(fd)
        let wire=try PeerWireIO.receiveAll(fd,count:80,deadline:deadline)
        guard Data(wire.dropFirst(32))==expectedBinding else{throw UpdateError.invalidSignature}
        try peer.stillMatches(fd)
        let key=SymmetricKey(data:secret)
        let nonce=try PeerTranscript.nonce()
        let auth=Data(HMAC<SHA256>.authenticationCode(for:PeerTranscript.response+wire+nonce,using:key))
        let response=nonce+auth
        try PeerWireIO.sendAll(fd,response,deadline:deadline)
        let confirmation=try PeerWireIO.receiveAll(fd,count:32,deadline:deadline)
        guard HMAC<SHA256>.isValidAuthenticationCode(confirmation,authenticating:PeerTranscript.confirmation+wire+response,using:key)
            else{throw UpdateError.invalidSignature}
        try peer.stillMatches(fd)
        // Mutable trust state is only authorized after the actual pinned
        // host confirms this exact transaction using the fresh inherited
        // capability. Never acknowledge ready before its work succeeds.
        let readyDeadline=DispatchTime.now().uptimeNanoseconds+UInt64(readyTimeoutMilliseconds)*1_000_000
        try beforeReady()
        try peer.stillMatches(fd)
        try PeerWireIO.checkDeadline(readyDeadline)
        let ready=Data(HMAC<SHA256>.authenticationCode(for:PeerTranscript.ready+wire+response+confirmation,using:key))
        try PeerWireIO.sendAll(fd,ready,deadline:readyDeadline)
        try PeerWireIO.checkDeadline(readyDeadline)
    }
}

/// Proof of a callback by the exact newly installed signed process. A different
/// process, stale transaction, stdout marker or caller's boolean cannot create
/// this receipt. Actual host startup must invoke the readiness signal only
/// after its own application invariants are healthy.
struct AuthenticatedCandidateReady {
    fileprivate let peer:SocketPeerProof
    fileprivate let transaction:UUID
    fileprivate let releaseDigest:Data
    fileprivate let candidate:VerifiedApplicationBundle
    fileprivate init(peer:SocketPeerProof,transaction:UUID,releaseDigest:Data,candidate:VerifiedApplicationBundle){
        self.peer=peer;self.transaction=transaction;self.releaseDigest=releaseDigest;self.candidate=candidate
    }
    func requireCurrent(fd:Int32,transaction:UUID,staged:StagedUpdateCandidate,role:InstalledBundleRole = .candidate)throws {
        let expected=role == .candidate ? staged.candidate:staged.prior
        guard self.transaction==transaction,releaseDigest==staged.authenticatedReleaseDigest,
              candidate==expected.bundle else{throw UpdateError.invalidSignature}
        try peer.stillMatches(fd)
    }
}

/// Fresh challenge binds ready to the observed signed process, actual path,
/// transaction and release. The random challenge is public session data, not a
/// secret; authentication is the kernel audit-token/code requirement, not echo.
enum CandidateStartupRefusal:Error,Equatable {case authenticatedFailure}

final class CandidateReadinessChallenge {
    private let transaction:UUID
    private let releaseDigest:Data
    private let wire:Data
    private let lock=NSLock()
    private var used=false
    init(transaction:UUID,releaseDigest:Data)throws {
        guard releaseDigest.count==32 else{throw UpdateError.invalidConfiguration}
        self.transaction=transaction;self.releaseDigest=releaseDigest
        var value=transaction.uuid
        wire=try PeerTranscript.nonce()+withUnsafeBytes(of:&value){Data($0)}+releaseDigest
    }
    @MainActor
    func authenticate(fd:Int32,launched:LaunchServicesCandidate,staged:StagedUpdateCandidate,role:InstalledBundleRole = .candidate)throws->AuthenticatedCandidateReady {
        // The trusted helper obtains PID from its actual LaunchServices launch,
        // never from a user-controlled argument or a candidate's claimed PID.
        guard releaseDigest==staged.authenticatedReleaseDigest else{throw UpdateError.invalidSignature}
        let pair=try staged.observePair()
        let expected=role == .candidate ? staged.candidate:staged.prior
        let retained=role == .candidate ? staged.prior:staged.candidate
        guard pair.installed==expected,pair.retained==retained else{throw UpdateError.invalidSignature}
        let bundle=expected.bundle
        let identity=try OfficialIdentity(teamID:bundle.teamID,bundleID:bundle.bundleID)
        let pid=try launched.livePID(transaction:transaction,staged:staged,role:role)
        let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:identity.requirement,
                                           bundle:bundle,expectedExecutable:staged.installedExecutable(role:role))
        try exchange(fd:fd,peer:peer)
        return AuthenticatedCandidateReady(peer:peer,transaction:transaction,releaseDigest:releaseDigest,candidate:bundle)
    }
    #if DEBUG
    func authenticateFixture(fd:Int32,peer:SocketPeerProof)throws{try exchange(fd:fd,peer:peer)}
    #endif
    private func exchange(fd:Int32,peer:SocketPeerProof)throws {
        lock.lock()
        guard !used else{lock.unlock();throw UpdateError.invalidTransition}
        used=true;lock.unlock()
        let deadline=DispatchTime.now().uptimeNanoseconds+5_000_000_000
        try peer.stillMatches(fd)
        try PeerWireIO.configure(fd)
        try PeerWireIO.sendAll(fd,wire,deadline:deadline)
        let response=try PeerWireIO.receiveAll(fd,count:wire.count,deadline:deadline)
        if response==Self.refusalMessage(wire) {
            try peer.stillMatches(fd)
            try PeerWireIO.sendAll(fd,Self.refusalAcknowledgement(wire),deadline:deadline)
            // Never construct an authenticated-ready receipt for unhealthy
            // startup. The helper must independently observe actual exit.
            throw CandidateStartupRefusal.authenticatedFailure
        }
        guard response==wire else{throw UpdateError.invalidSignature}
        try peer.stillMatches(fd)
        try PeerWireIO.checkDeadline(deadline)
    }
    private static func refusalMessage(_ challenge:Data)->Data {
        var refused=challenge;refused[0]^=0xA5;return refused
    }
    private static func refusalAcknowledgement(_ challenge:Data)->Data {
        var ack=challenge;ack[0]^=0x5A;return ack
    }
    static func respondAfterFailedApplicationStartup(fd:Int32,peer:SocketPeerProof)throws {
        let deadline=DispatchTime.now().uptimeNanoseconds+150_000_000_000
        try peer.stillMatches(fd)
        try PeerWireIO.configure(fd)
        let challenge=try PeerWireIO.receiveAll(fd,count:80,deadline:deadline)
        try peer.stillMatches(fd)
        try PeerWireIO.sendAll(fd,refusalMessage(challenge),deadline:deadline)
        // The helper hangs up right after this answer, so there is nobody left to check.
        guard try PeerWireIO.receiveAll(fd,count:80,deadline:deadline)==refusalAcknowledgement(challenge) else{throw UpdateError.invalidSignature}
    }
    /// Application side, ONLY after actual initialization and host-specific
    /// health checks. This transmits public challenge bytes and no vault data.
    /// The caller retains this dedicated connection until helper commit/close.
    static func respondAfterApplicationReady(fd:Int32)throws {
        // The signed helper verifies both bundles and may invoke four bounded
        // platform policy tools before sending its challenge. Never assume the
        // helper can finish those checks within the wire exchange timeout.
        let deadline=DispatchTime.now().uptimeNanoseconds+600_000_000_000
        try PeerWireIO.configure(fd)
        let challenge=try PeerWireIO.receiveAll(fd,count:80,deadline:deadline)
        try PeerWireIO.sendAll(fd,challenge,deadline:deadline)
    }
}
