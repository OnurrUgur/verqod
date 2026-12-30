import Foundation
import CryptoKit
import LocalAuthentication
import Darwin

/// Only an explicit user-requested setup or repair may initiate a control
/// operation. There is no reset/delete operation, and the helper independently
/// verifies a fresh pinned peer, exact signed evidence, and local consent.
/// The two `confirm` cases belong to `confirmManualRecovery` and
/// `confirmMalformedMarkerRecovery`; `performCheckpointOperation` refuses them.
public enum VerqodCheckpointOperation:String,Sendable {
    case provision,resumeProvisioning,repairEvidence,confirmManualRecovery,confirmMalformedMarkerRecovery
    var prompt:String {
        switch self {
        case .provision:return "Set up secure software update verification for this application"
        case .resumeProvisioning:return "Resume interrupted secure update verification setup"
        case .repairEvidence:return "Repair secure update verification without resetting its protected history"
        case .confirmManualRecovery:return "Confirm this installed official version for secure update recovery"
        case .confirmMalformedMarkerRecovery:return "Confirm this installed official version to recover damaged update state"
        }
    }
}

enum CheckpointControlBinding {
    static func digest(operation:VerqodCheckpointOperation,authorization:Data,manifest:Data,markerDigest:Data?=nil)->Data {
        let domain=Data("Verqod/checkpoint-control/v1\u{0}".utf8)
        var message=domain+Data(operation.rawValue.utf8)+Data([0])
            + Data(SHA256.hash(data:authorization))+Data(SHA256.hash(data:manifest))
        if let markerDigest {
            message+=Data("Verqod/malformed-marker/v1".utf8)+Data([0])+markerDigest
        }
        return Data(SHA256.hash(data:message))
    }
    // A separate OS-owned biometric/password prompt, not a caller-supplied
    // boolean. Never authenticate with a reused credential or touch the vault.
    static func requestLocalConsent(_ operation:VerqodCheckpointOperation)throws {
        final class Result: @unchecked Sendable {
            let lock=NSLock();var success=false
            func set(_ value:Bool){lock.withLock{success=value}}
            func read()->Bool{lock.withLock{success}}
        }
        let context=LAContext()
        context.touchIDAuthenticationAllowableReuseDuration=0
        let result=Result(),done=DispatchSemaphore(value:0)
        var error:NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication,error:&error) else{throw UpdateError.invalidTransition}
        context.evaluatePolicy(.deviceOwnerAuthentication,localizedReason:operation.prompt){success,_ in
            result.set(success);done.signal()
        }
        defer{context.invalidate()}
        guard done.wait(timeout:.now()+90) == .success,result.read() else{throw UpdateError.invalidTransition}
    }
}

/// Only the library's default support path may be created for explicit
/// control operations. Caller-chosen custom paths are never created here.
enum PrivateCheckpointParent {
    static func prepare(anchorDirectory:URL,supportRoot:URL,product:String)throws {
        guard isSafeProduct(product),
              supportRoot.path==supportRoot.resolvingSymlinksInPath().standardizedFileURL.path,
              anchorDirectory.path==supportRoot.appendingPathComponent("Verqod").appendingPathComponent(product).appendingPathComponent("Anchor").path
            else{throw UpdateError.invalidConfiguration}
        let root=open(supportRoot.path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
        guard root>=0 else{throw UpdateError.checkpointUnavailable}
        defer{close(root)}
        var rootInfo=stat(),namedRoot=stat()
        guard fstat(root,&rootInfo)==0,rootInfo.st_mode&S_IFMT==S_IFDIR,rootInfo.st_uid==geteuid(),
              rootInfo.st_mode&0o022==0,lstat(supportRoot.path,&namedRoot)==0,
              rootInfo.st_dev==namedRoot.st_dev,rootInfo.st_ino==namedRoot.st_ino else{throw UpdateError.invalidSignature}
        func child(_ name:String,_ parent:Int32)throws->Int32 {
            let created=mkdirat(parent,name,0o700)==0
            guard created || errno==EEXIST else{throw UpdateError.checkpointUnavailable}
            let fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
            guard fd>=0 else{throw UpdateError.checkpointUnavailable}
            var ok=false;defer{if !ok{close(fd)}}
            var opened=stat(),named=stat()
            guard fstat(fd,&opened)==0,opened.st_mode&S_IFMT==S_IFDIR,opened.st_uid==geteuid(),
                  opened.st_mode&0o7777==0o700,
                  fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)==0,
                  named.st_dev==opened.st_dev,named.st_ino==opened.st_ino else{throw UpdateError.invalidSignature}
            if created {
                guard fsync(fd)==0,fcntl(fd,F_FULLFSYNC)==0,
                      fsync(parent)==0,fcntl(parent,F_FULLFSYNC)==0 else{throw UpdateError.checkpointUnavailable}
            }
            ok=true;return fd
        }
        let scope=try child("Verqod",root);defer{close(scope)}
        let app=try child(product,scope);defer{close(app)}
        let expected=anchorDirectory.deletingLastPathComponent()
        var opened=stat(),named=stat()
        guard fstat(app,&opened)==0,lstat(expected.path,&named)==0,named.st_dev==opened.st_dev,named.st_ino==opened.st_ino,
              expected.path==expected.resolvingSymlinksInPath().standardizedFileURL.path else{throw UpdateError.invalidSignature}
    }
}
