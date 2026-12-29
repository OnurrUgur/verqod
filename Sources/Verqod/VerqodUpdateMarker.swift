import CryptoKit
import Darwin
import Foundation

/// A small private file that says "an update is under way", shared by the app
/// and its helper.
///
/// It closes the gaps the update engine can't see: an app opened by hand while
/// its bundle is being replaced, two copies starting an update at once, and a
/// launch after an update that never finished. It authorizes nothing. The
/// signed helper still authenticates the app, the release and the app's exit on
/// its own. The file goes after the app's verified abort, after the helper's
/// finished transaction, or at a later launch once the app verified itself and
/// saw that nothing is left to decide. Anything unclear keeps it.
public struct VerqodUpdateMarker: Sendable {
    public enum Status: Equatable, Sendable { case clear, pending(UUID), unavailable }
    public struct Failure: Error, CustomStringConvertible {
        public let description = "An update is under way or was not finished."
    }

    public let directory: URL
    /// False in a build without a signed updater configuration. Such a build
    /// can neither start nor finish an update, so a stray marker or lock file
    /// must not close the app.
    public let updaterConfigured: Bool

    public init(directory: URL, updaterConfigured: Bool = true) {
        self.directory = directory
        self.updaterConfigured = updaterConfigured
    }
    /// The place the stock helper looks: `Application Support/Verqod/<bundle id>/Host`.
    public static func standard(product: String, updaterConfigured: Bool = true) throws -> Self {
        Self(directory: try supportRoot().appendingPathComponent("Verqod").appendingPathComponent(product).appendingPathComponent("Host"),
             updaterConfigured: updaterConfigured)
    }
    /// From the account's home folder, not `HOME`, which a caller could change.
    static func supportRoot() throws -> URL {
        guard let home = getpwuid(getuid()).flatMap({ $0.pointee.pw_dir.map { String(cString: $0) } }) else { throw UpdateError.invalidConfiguration }
        return URL(fileURLWithPath: home).appendingPathComponent("Library/Application Support")
    }
    /// Creates the standard folder, private to this user. Call it before `begin`.
    public func createStandardDirectory(product: String) throws { try createDirectory(supportRoot: Self.supportRoot(), product: product) }
    func createDirectory(supportRoot: URL, product: String) throws {
        let parent = supportRoot.appendingPathComponent("Verqod").appendingPathComponent(product)
        guard directory.path == parent.appendingPathComponent("Host").path else { throw UpdateError.invalidConfiguration }
        try PrivateCheckpointParent.prepare(anchorDirectory: parent.appendingPathComponent("Anchor"), supportRoot: supportRoot, product: product)
        guard mkdir(directory.path, 0o700) == 0 || errno == EEXIST else { throw Failure() }
        let fd = openDirectory()
        guard fd >= 0 else { throw Failure() }
        close(fd)
    }
    private static let marker = "verqod-update.pending"
    private static let lockFile = "verqod-update.lock"
    private static let helperLock = "verqod-helper.active"
    private static let firstTry = "verqod-update.tried"
    private static let target = "verqod-update.target"

    public final class Lease: @unchecked Sendable {
        private let fd: Int32
        fileprivate init(_ fd: Int32) { self.fd = fd }
        deinit { close(fd) }
    }

    private func openDirectory() -> Int32 { openDirectoryResult().fd }

    /// Captures `errno` before anything else can change it.
    private func openDirectoryResult() -> (fd: Int32, error: Int32) {
        let (fd, error) = directory.path.withCString { path -> (Int32, Int32) in
            let fd = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            return (fd, fd < 0 ? errno : 0)
        }
        guard fd >= 0 else { return (-1, error) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            close(fd); return (-1, EACCES)
        }
        return (fd, 0)
    }

    private func regularFile(_ fd: Int32, size: Int? = nil) -> Bool {
        var info = stat()
        return fstat(fd, &info) == 0 && info.st_mode & S_IFMT == S_IFREG &&
               info.st_uid == geteuid() && info.st_nlink == 1 && info.st_mode & 0o777 == 0o600 &&
               (size == nil || info.st_size == off_t(size!))
    }

    private func lock(_ directory: Int32, name: String = Self.lockFile, how: Int32,
                      waitMilliseconds:Int=0) throws -> Lease {
        let fd = openat(directory, name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard fd >= 0 else { throw Failure() }
        var acquired=false
        defer{if !acquired{close(fd)}}
        guard regularFile(fd,size:0) else{throw Failure()}
        let deadline=DispatchTime.now().uptimeNanoseconds+UInt64(waitMilliseconds)*1_000_000
        while true {
            if flock(fd,how|LOCK_NB)==0 {
                // The acquired lock must still be the named private file.
                var held=stat(),named=stat()
                guard fstat(fd,&held)==0,fstatat(directory,name,&named,AT_SYMLINK_NOFOLLOW)==0,
                      held.st_dev==named.st_dev,held.st_ino==named.st_ino,regularFile(fd,size:0)
                    else{throw Failure()}
                acquired=true
                return Lease(fd)
            }
            guard errno==EWOULDBLOCK || errno==EINTR || errno==EAGAIN,
                  DispatchTime.now().uptimeNanoseconds<deadline else{throw Failure()}
            usleep(10_000)
        }
    }

    fileprivate struct MarkerIdentity:Equatable, Sendable {
        let transaction:UUID
        let device:UInt64, inode:UInt64
        let modificationSeconds:Int, modificationNanos:Int
        let changeSeconds:Int, changeNanos:Int
        init(_ transaction:UUID,_ value:stat) {
            self.transaction=transaction
            device=UInt64(bitPattern:Int64(value.st_dev));inode=UInt64(value.st_ino)
            modificationSeconds=value.st_mtimespec.tv_sec;modificationNanos=value.st_mtimespec.tv_nsec
            changeSeconds=value.st_ctimespec.tv_sec;changeNanos=value.st_ctimespec.tv_nsec
        }
    }
    private enum Observation {case clear,pending(MarkerIdentity),unavailable}

    private func observeMarker(_ directory:Int32)->Observation {
        let fd=openat(directory,Self.marker,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else{return errno==ENOENT ? .clear:.unavailable}
        defer{close(fd)}
        var before=stat(),after=stat(),named=stat()
        guard regularFile(fd,size:36),fstat(fd,&before)==0 else{return .unavailable}
        var buffer=[UInt8](repeating:0,count:36)
        let count=buffer.withUnsafeMutableBytes{Darwin.read(fd,$0.baseAddress!,$0.count)}
        guard count==36,let string=String(bytes:buffer,encoding:.utf8),
              let id=UUID(uuidString:string),id.uuidString==string,
              fstat(fd,&after)==0,fstatat(directory,Self.marker,&named,AT_SYMLINK_NOFOLLOW)==0,
              regularFile(fd,size:36),
              MarkerIdentity(id,before)==MarkerIdentity(id,after),
              MarkerIdentity(id,after)==MarkerIdentity(id,named) else{return .unavailable}
        return .pending(MarkerIdentity(id,after))
    }

    private func readStatus(_ directory:Int32)->Status {
        switch observeMarker(directory) {
        case .clear:return .clear
        case .pending(let identity):return .pending(identity.transaction)
        case .unavailable:return .unavailable
        }
    }

    public func status() -> Status {
        guard updaterConfigured else { return .clear }
        let (fd, error) = openDirectoryResult()
        guard fd >= 0 else { return error == ENOENT ? .clear : .unavailable }
        defer { close(fd) }
        return readStatus(fd)
    }

    /// Serialize against a process holding a shared launch permit. Never replace
    /// a pending marker (including malformed or tampered markers).
    public func begin(transaction: UUID) throws -> Bool { try begin(transaction: transaction, application: nil) }
    /// `application` is the copy that will be replaced, `codeDigest` its code.
    func begin(transaction: UUID, application: URL?, codeDigest: String = "") throws -> Bool {
        let dir = openDirectory()
        guard dir >= 0 else { throw Failure() }
        defer { close(dir) }
        // Another copy may be deleting its leftovers, which can take a moment.
        let lease = try lock(dir, how: LOCK_EX, waitMilliseconds: 5_000)
        defer { withExtendedLifetime(lease) {} }
        guard readStatus(dir) == .clear else { return false }
        if let application { try noteTarget(application, codeDigest: codeDigest, transaction: transaction, in: dir) }
        let fd = openat(dir, Self.marker, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        let bytes = Data(transaction.uuidString.utf8)
        guard bytes.withUnsafeBytes({ Darwin.write(fd, $0.baseAddress!, $0.count) }) == bytes.count,
              fsync(fd) == 0, fsync(dir) == 0 else { throw Failure() }
        return true
    }

    public func finish(transaction: UUID) throws -> Bool {
        let dir = openDirectory()
        guard dir >= 0 else { throw Failure() }
        defer { close(dir) }
        // Another process may briefly hold the shared lock as it refuses the pending
        // marker. Retry for at most two seconds, not forever.
        let lease = try lock(dir, how: LOCK_EX, waitMilliseconds:2_000)
        defer { withExtendedLifetime(lease) {} }
        guard readStatus(dir) == .pending(transaction) else { return false }
        guard unlinkat(dir, Self.marker, 0) == 0, fsync(dir) == 0 else { throw Failure() }
        return true
    }

    /// Held until LaunchServices has received the open request, preventing the
    /// host from starting a transaction in the check-to-launch gap.
    public func withLaunchPermit<T>(_ operation: () throws -> T) throws -> T {
        guard updaterConfigured else { return try operation() }
        var (dir, error) = openDirectoryResult()
        if dir < 0 {
            // A first start may create only the private coordination
            // directory. This closes even the fresh-install
            // check-to-launch gap with an exclusive marker creation.
            guard error == ENOENT,
                  mkdir(directory.path,0o700)==0 || errno==EEXIST else{throw Failure()}
            (dir, error) = openDirectoryResult()
        }
        guard dir>=0 else{throw Failure()}
        defer { close(dir) }
        let lease = try lock(dir, how: LOCK_SH)
        defer { withExtendedLifetime(lease) {} }
        guard readStatus(dir) == .clear else { throw Failure() }
        return try operation()
    }

    /// Held only by the exact helper process while it performs this update.
    /// A manually launched app during an active replacement exits before
    /// touching its data; a stale marker instead gives explicit recovery UI.
    public func claimHelper(transaction: UUID) throws -> Lease {
        let dir = openDirectory()
        guard dir >= 0 else { throw Failure() }
        defer { close(dir) }
        // Another process may briefly hold the lock to see whether we run.
        let lease = try lock(dir, name: Self.helperLock, how: LOCK_EX, waitMilliseconds: 1_000)
        guard readStatus(dir) == .pending(transaction) else { throw Failure() }
        return lease
    }

    public enum HelperActivity:Equatable, Sendable {case inactive,active,unavailable}
    /// Only an observed lock contention on the validated named private
    /// file counts as active; inaccessible, unsafe or substituted paths
    /// are unavailable. Both remain fail-closed for ordinary admission.
    public func helperActivity()->HelperActivity {
        guard updaterConfigured else{return .inactive}
        let (dir,error)=openDirectoryResult()
        guard dir>=0 else{return error == ENOENT ? .inactive:.unavailable}
        defer{close(dir)}
        let fd=openat(dir,Self.helperLock,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0o600)
        guard fd>=0 else{return .unavailable}
        defer{close(fd)}
        guard regularFile(fd,size:0) else{return .unavailable}
        let rc=flock(fd,LOCK_SH|LOCK_NB)
        let lockError=errno
        var held=stat(),named=stat()
        guard fstat(fd,&held)==0,fstatat(dir,Self.helperLock,&named,AT_SYMLINK_NOFOLLOW)==0,
              held.st_dev==named.st_dev,held.st_ino==named.st_ino,regularFile(fd,size:0)
        else{return .unavailable}
        if rc==0{return .inactive}
        return lockError==EWOULDBLOCK || lockError==EAGAIN ? .active:.unavailable
    }
    public func helperIsActive()->Bool {helperActivity() != .inactive}
    public enum StartupMode:Equatable, Sendable {
        case normal,candidate,recovery,blocked
    }
    /// The durable marker governs admission BEFORE the app opens its data, including manual launches after an interrupted update.
    /// Only a helper that is really seen running closes the app. A folder that
    /// can't be read leads to recovery, so it never locks people out.
    public static func startupMode(status:Status,helper:HelperActivity,candidateRequested:Bool)->StartupMode {
        if candidateRequested {
            if case .pending=status,helper == .active{return .candidate}
            return .blocked
        }
        if helper == .active{return .blocked}
        return status == .clear && helper == .inactive ? .normal:.recovery
    }
    /// A folder restored or copied with loose permissions is made private
    /// again, if it is this user's own real folder. Files of other users in it
    /// are still refused one by one.
    func repairPermissions() {
        let fd=directory.path.withCString{Darwin.open($0,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)}
        guard fd>=0 else{return}
        defer{close(fd)}
        var info=stat()
        guard fstat(fd,&info)==0,info.st_mode&S_IFMT==S_IFDIR,info.st_uid==geteuid(),
              info.st_mode&0o077 != 0 else{return}
        _=fchmod(fd,0o700)
    }

    /// A recovery claim retains the same exclusive activity lease used by
    /// update helpers. It binds the precise observed marker inode/contents and
    /// private directory. The claim grants NO release or recovery authority.
    /// An app calls `finishRecovery` itself only after the helper verified the
    /// installation and the user approved. `VerqodUpdater.launch` also uses it
    /// when the verified app finds nothing left to decide.
    public final class RecoveryClaim: @unchecked Sendable {
        fileprivate let lease:Lease
        fileprivate let directoryDevice:UInt64,directoryInode:UInt64
        private let observed:MarkerIdentity
        public var transaction:UUID{observed.transaction}
        fileprivate init(lease:Lease, directory:stat, observed:MarkerIdentity) {
            self.lease=lease;directoryDevice=UInt64(bitPattern:Int64(directory.st_dev))
            directoryInode=UInt64(directory.st_ino);self.observed=observed
        }
        fileprivate func matches(_ candidate:MarkerIdentity)->Bool{observed==candidate}
    }
    public func claimRecovery(transaction:UUID)throws->RecoveryClaim {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir)}
        let lease=try lock(dir,name:Self.helperLock,how:LOCK_EX)
        let markerLease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(markerLease){}}
        var info=stat()
        guard fstat(dir,&info)==0,case .pending(let marker)=observeMarker(dir),
              marker.transaction==transaction else{throw Failure()}
        return RecoveryClaim(lease:lease,directory:info,observed:marker)
    }
    public func finishRecovery(_ claim:RecoveryClaim)throws->Bool {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir);withExtendedLifetime(claim){}}
        var info=stat()
        guard fstat(dir,&info)==0,UInt64(bitPattern:Int64(info.st_dev))==claim.directoryDevice,
              UInt64(info.st_ino)==claim.directoryInode else{return false}
        let markerLease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(markerLease){}}
        guard case .pending(let current)=observeMarker(dir),claim.matches(current) else{return false}
        guard unlinkat(dir,Self.marker,0)==0,fsync(dir)==0 else{throw Failure()}
        _=unlinkat(dir,Self.firstTry,0)
        return true
    }
    /// True once for each update: before an unconfirmed version gets its try.
    func recordFirstTry(_ claim:RecoveryClaim)->Bool {
        let dir=openDirectory()
        guard dir>=0 else{return false}
        defer{close(dir)}
        let text=Data(claim.transaction.uuidString.utf8)
        let old=openat(dir,Self.firstTry,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        if old>=0 {
            defer{close(old)}
            var buffer=[UInt8](repeating:0,count:37)
            let count=buffer.withUnsafeMutableBytes{Darwin.read(old,$0.baseAddress!,$0.count)}
            // Only a complete note about another update may be replaced.
            guard regularFile(old),count==36,let id=UUID(uuidString:String(decoding:buffer.prefix(36),as:UTF8.self)),id != claim.transaction,
                  unlinkat(dir,Self.firstTry,0)==0 else{return false}
        }else if errno != ENOENT{return false}
        let new=openat(dir,Self.firstTry,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
        guard new>=0 else{return false}
        defer{close(new)}
        return text.withUnsafeBytes{Darwin.write(new,$0.baseAddress!,$0.count)}==text.count && fsync(new)==0 && fsync(dir)==0
    }
    /// Keeps helpers away while no update is under way. Fails if one is.
    func claimIdle()throws->Lease {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir)}
        // Shared, so that opening the app stays possible. `begin` needs it alone.
        let lease=try lock(dir,how:LOCK_SH)
        guard readStatus(dir) == .clear else{throw Failure()}
        return lease
    }
    /// Notes which copy of the app is about to be updated, because another copy
    /// must not judge this one's update. The caller holds the lock.
    private func noteTarget(_ application:URL,codeDigest:String,transaction:UUID,in dir:Int32)throws {
        guard unlinkat(dir,Self.target,0)==0 || errno==ENOENT else{throw Failure()}
        let fd=openat(dir,Self.target,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
        guard fd>=0 else{throw Failure()}
        defer{close(fd)}
        let text=Data((transaction.uuidString+"\n"+codeDigest+"\n"+application.path).utf8)
        guard text.withUnsafeBytes({Darwin.write(fd,$0.baseAddress!,$0.count)})==text.count,fsync(fd)==0 else{throw Failure()}
    }
    private struct Note { let transaction: UUID, path: String, codeDigest: String }
    private func readNote()->Note? {
        let dir=openDirectory()
        guard dir>=0 else{return nil}
        defer{close(dir)}
        let fd=openat(dir,Self.target,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else{return nil}
        defer{close(fd)}
        var buffer=[UInt8](repeating:0,count:4096)
        let count=buffer.withUnsafeMutableBytes{Darwin.read(fd,$0.baseAddress!,$0.count)}
        guard regularFile(fd),count>0,count<buffer.count else{return nil}
        // Transaction, code digest, then the path, which may hold any character.
        let parts=buffer[..<count].split(separator:0x0A,maxSplits:2,omittingEmptySubsequences:false).map{String(decoding:$0,as:UTF8.self)}
        guard parts.count==3,let id=UUID(uuidString:parts[0]),parts[1].isEmpty || isHexDigest(parts[1]),!parts[2].isEmpty else{return nil}
        return Note(transaction:id,path:parts[2],codeDigest:parts[1])
    }
    /// The digest of the version that started this update, if it was noted.
    func startedBy(_ transaction:UUID)->String? {
        guard let note=readNote(),note.transaction==transaction,!note.codeDigest.isEmpty else{return nil}
        return note.codeDigest
    }
    /// The path of the other copy that an unfinished update belongs to, or nil
    /// when it is this copy's, when that copy is gone, or when nothing says so.
    func otherCopy(than application:URL,transaction:UUID?)->String? {
        guard let note=readNote(),transaction==nil || note.transaction==transaction else{return nil}
        let path=note.path
        guard path != application.path else{return nil}
        var noted=stat(),own=stat()
        if stat(path,&noted)==0 {
            // The same bundle under another spelling of its path is not another copy.
            return stat(application.path,&own)==0 && noted.st_dev==own.st_dev && noted.st_ino==own.st_ino ? nil:path
        }
        // Not there: deleted, unless its disk is only not connected right now.
        let parts=path.split(separator:"/")
        return parts.count>2 && parts[0]=="Volumes" && !FileManager.default.fileExists(atPath:"/Volumes/"+parts[1]) ? path:nil
    }

    /// Lets people use the app while an unfinished update stays unresolved. It
    /// keeps the marker, gives no update authority, and holds the helper's lock
    /// while the lease lives, so no helper can replace the app meanwhile.
    public func claimHostAccess()throws->Lease {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir)}
        let lease=try lock(dir,name:Self.helperLock,how:LOCK_EX)
        guard readStatus(dir) != .clear else{throw Failure()}
        return lease
    }
    /// A crash can leave a private regular marker partly written. This
    /// record binds its actual inode, stat times and byte hash without
    /// pretending a truncated value contains an original transaction UUID.
    fileprivate struct MalformedIdentity:Equatable,Sendable {
        let device:UInt64,inode:UInt64, size:Int64
        let msec:Int,mnsec:Int,csec:Int,cnsec:Int
        let bytesHash:Data
        init(_ info:stat,bytes:Data) {
            device=UInt64(bitPattern:Int64(info.st_dev));inode=UInt64(info.st_ino);size=info.st_size
            msec=info.st_mtimespec.tv_sec;mnsec=info.st_mtimespec.tv_nsec
            csec=info.st_ctimespec.tv_sec;cnsec=info.st_ctimespec.tv_nsec
            bytesHash=Data(SHA256.hash(data:bytes))
        }
        var digest:Data {
            let header=Data("verqod-malformed-marker-v1|\(device)|\(inode)|\(size)|\(msec)|\(mnsec)|\(csec)|\(cnsec)|".utf8)
            return Data(SHA256.hash(data:header+bytesHash))
        }
    }
    private func observeMalformed(_ dir:Int32)->MalformedIdentity? {
        let fd=openat(dir,Self.marker,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else{return nil}
        defer{close(fd)}
        var before=stat(),after=stat(),named=stat()
        guard regularFile(fd),fstat(fd,&before)==0,before.st_size>=0,before.st_size<=36 else{return nil}
        // Read one byte beyond the maximum to detect growth; no unbounded IO.
        var buffer=[UInt8](repeating:0,count:37)
        let count=buffer.withUnsafeMutableBytes{Darwin.read(fd,$0.baseAddress!,$0.count)}
        guard count==Int(before.st_size),count>=0 else{return nil}
        let bytes=Data(buffer.prefix(count))
        if count==36,let value=String(data:bytes,encoding:.utf8),
           let id=UUID(uuidString:value),id.uuidString==value{return nil}
        guard fstat(fd,&after)==0,fstatat(dir,Self.marker,&named,AT_SYMLINK_NOFOLLOW)==0,
              regularFile(fd),named.st_mode & S_IFMT==S_IFREG,named.st_uid==geteuid(),
              named.st_nlink==1,named.st_mode & 0o777==0o600,
              MalformedIdentity(before,bytes:bytes)==MalformedIdentity(after,bytes:bytes),
              MalformedIdentity(after,bytes:bytes)==MalformedIdentity(named,bytes:bytes)
        else{return nil}
        return MalformedIdentity(after,bytes:bytes)
    }
    public func canClaimMalformedRecovery()->Bool {
        let dir=openDirectory()
        guard dir>=0 else{return false}
        defer{close(dir)}
        return observeMalformed(dir) != nil
    }
    public final class MalformedRecoveryClaim:@unchecked Sendable {
        fileprivate let lease:Lease
        fileprivate let directoryDevice:UInt64,directoryInode:UInt64
        fileprivate let observed:MalformedIdentity
        /// A fresh case identifier, NOT an alleged historical transaction.
        public let caseID=UUID()
        public var markerDigest:Data{observed.digest}
        fileprivate init(lease:Lease,directory:stat,observed:MalformedIdentity){
            self.lease=lease;directoryDevice=UInt64(bitPattern:Int64(directory.st_dev))
            directoryInode=UInt64(directory.st_ino);self.observed=observed
        }
    }
    public func claimMalformedRecovery()throws->MalformedRecoveryClaim {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir)}
        let lease=try lock(dir,name:Self.helperLock,how:LOCK_EX)
        let markerLease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(markerLease){}}
        var info=stat()
        guard fstat(dir,&info)==0,let marker=observeMalformed(dir) else{throw Failure()}
        return MalformedRecoveryClaim(lease:lease,directory:info,observed:marker)
    }
    public func finishMalformedRecovery(_ claim:MalformedRecoveryClaim)throws->Bool {
        let dir=openDirectory()
        guard dir>=0 else{throw Failure()}
        defer{close(dir);withExtendedLifetime(claim){}}
        var info=stat()
        guard fstat(dir,&info)==0,UInt64(bitPattern:Int64(info.st_dev))==claim.directoryDevice,
              UInt64(info.st_ino)==claim.directoryInode else{return false}
        let lease=try lock(dir,how:LOCK_EX,waitMilliseconds:2_000)
        defer{withExtendedLifetime(lease){}}
        guard let current=observeMalformed(dir),current==claim.observed else{return false}
        guard unlinkat(dir,Self.marker,0)==0,fsync(dir)==0 else{throw Failure()}
        return true
    }
}
