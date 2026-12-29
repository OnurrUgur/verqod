import Foundation
import Darwin

/// Raw untrusted transfer bytes only. No credentials and no signed-release
/// authority until HelperReleasePreparation independently verifies them.
struct HelperMaterial {
    let authorization:Data
    let manifest:Data
    let asset:Data
    private struct Identity:Equatable {
        let device:dev_t,inode:ino_t,mode:mode_t,uid:uid_t,size:off_t
        let changedSeconds:Int,changedNanos:Int,bornSeconds:Int,bornNanos:Int
        init(_ node:stat){
            device=node.st_dev;inode=node.st_ino;mode=node.st_mode;uid=node.st_uid;size=node.st_size
            changedSeconds=node.st_ctimespec.tv_sec;changedNanos=node.st_ctimespec.tv_nsec
            bornSeconds=node.st_birthtimespec.tv_sec;bornNanos=node.st_birthtimespec.tv_nsec
        }
    }
    private let directory:URL
    private let directoryIdentity:Identity
    private let fileIdentities:[String:Identity]
    private static let names=Set(["authorization.json","manifest.json","asset.aar"])
    private static let metadataLimit=96*1024
    private static func checkLimit(_ limit:Int)throws {
        guard (1...128*1024*1024).contains(limit) else{throw UpdateError.invalidConfiguration}
    }
    private static func directoryFD(_ url:URL)throws->Int32 {
        let canonical=url.standardizedFileURL
        guard url.isFileURL,canonical.path==url.path,canonical.path==canonical.resolvingSymlinksInPath().path
            else{throw UpdateError.invalidConfiguration}
        var before=stat(),actual=stat()
        guard lstat(canonical.path,&before)==0,before.st_mode&S_IFMT==S_IFDIR,before.st_uid==geteuid(),before.st_mode&0o777==0o700
            else{throw UpdateError.invalidSignature}
        let fd=open(canonical.path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
        guard fd>=0 else{throw UpdateError.invalidTransition}
        guard fstat(fd,&actual)==0,actual.st_mode&S_IFMT==S_IFDIR,actual.st_uid==geteuid(),
              actual.st_mode&0o777==0o700,actual.st_dev==before.st_dev,actual.st_ino==before.st_ino
            else{close(fd);throw UpdateError.invalidSignature}
        return fd
    }
    private static func exactNames(_ fd:Int32)throws {
        let duplicate=fcntl(fd,F_DUPFD_CLOEXEC,0)
        guard duplicate>=0 else{throw UpdateError.invalidTransition}
        guard let stream=fdopendir(duplicate) else{close(duplicate);throw UpdateError.invalidTransition}
        defer{closedir(stream)}
        var result=Set<String>()
        rewinddir(stream)
        while true {
            errno=0
            guard let entry=readdir(stream) else{
                guard errno==0 else{throw UpdateError.invalidTransition};break
            }
            var raw=entry.pointee.d_name
            let capacity=MemoryLayout.size(ofValue:raw)
            let name=withUnsafePointer(to:&raw){$0.withMemoryRebound(to:CChar.self,capacity:capacity){String(cString:$0)}}
            if name=="." || name==".."{continue}
            // Reject unexpected names immediately; never enumerate an
            // arbitrarily large attacker-controlled directory.
            guard names.contains(name),result.insert(name).inserted else{throw UpdateError.invalidSignature}
        }
        guard result==names else{throw UpdateError.invalidSignature}
    }
    private static func read(_ name:String,dir:Int32,maximum:Int)throws->(Data,Identity) {
        let fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
        guard fd>=0 else{throw UpdateError.invalidSignature}
        defer{close(fd)}
        var before=stat(),after=stat()
        guard fstat(fd,&before)==0,before.st_mode&S_IFMT==S_IFREG,before.st_uid==geteuid(),
              before.st_mode&0o777==0o600,before.st_nlink==1,before.st_size>0,before.st_size<=maximum
            else{throw UpdateError.invalidSignature}
        var data=Data(count:Int(before.st_size))
        try data.withUnsafeMutableBytes{raw in
            guard let base=raw.baseAddress else{throw UpdateError.invalidTransition}
            var offset=0
            while offset<raw.count {
                let n=Darwin.read(fd,base.advanced(by:offset),raw.count-offset)
                if n<0 && errno==EINTR{continue}
                guard n>0 else{throw UpdateError.invalidTransition};offset+=n
            }
        }
        var extra:UInt8=0
        guard Darwin.read(fd,&extra,1)==0,fstat(fd,&after)==0,after.st_dev==before.st_dev,after.st_ino==before.st_ino,
              after.st_size==before.st_size,after.st_nlink==1,Identity(after)==Identity(before)
            else{throw UpdateError.invalidSignature}
        return (data,Identity(after))
    }
    static func read(directory:URL,maximumAssetBytes:Int)throws->Self {
        try checkLimit(maximumAssetBytes)
        let fd=try directoryFD(directory);defer{close(fd)}
        var root=stat(),after=stat()
        guard fstat(fd,&root)==0 else{throw UpdateError.invalidSignature}
        try exactNames(fd)
        let auth=try read("authorization.json",dir:fd,maximum:metadataLimit)
        let manifest=try read("manifest.json",dir:fd,maximum:metadataLimit)
        let asset=try read("asset.aar",dir:fd,maximum:maximumAssetBytes)
        try exactNames(fd)
        guard fstat(fd,&after)==0,Identity(root)==Identity(after) else{throw UpdateError.invalidSignature}
        return HelperMaterial(authorization:auth.0,manifest:manifest.0,asset:asset.0,directory:directory,directoryIdentity:Identity(root),
            fileIdentities:["authorization.json":auth.1,"manifest.json":manifest.1,"asset.aar":asset.1])
    }
    /// Only after authenticated terminal outcome. Never recursively delete or
    /// follow a path; validate the exact private temporary directory, original
    /// inode metadata and contents first. Keep ambiguous/changed material.
    func removeAfterTerminalOutcome()throws {
        let temp=URL(fileURLWithPath:"/tmp").resolvingSymlinksInPath()
        let name=directory.lastPathComponent
        guard directory.deletingLastPathComponent().path==temp.path,
              name.hasPrefix("verqod-material-"),name.utf8.count=="verqod-material-".utf8.count+6
            else{throw UpdateError.invalidConfiguration}
        let fd=try Self.directoryFD(directory);defer{close(fd)}
        var root=stat()
        guard fstat(fd,&root)==0,Identity(root)==directoryIdentity else{throw UpdateError.invalidSignature}
        try Self.exactNames(fd)
        for (name,bytes) in [("authorization.json",authorization),("manifest.json",manifest),("asset.aar",asset)] {
            let actual=try Self.read(name,dir:fd,maximum:bytes.count)
            guard actual.0==bytes,actual.1==fileIdentities[name] else{throw UpdateError.invalidSignature}
        }
        try Self.exactNames(fd)
        for name in Self.names {
            var node=stat()
            guard fstatat(fd,name,&node,AT_SYMLINK_NOFOLLOW)==0,Identity(node)==fileIdentities[name],
                  unlinkat(fd,name,0)==0 else{throw UpdateError.invalidSignature}
        }
        var named=stat()
        guard lstat(directory.path,&named)==0,named.st_mode&S_IFMT==S_IFDIR,
              named.st_dev==directoryIdentity.device,named.st_ino==directoryIdentity.inode,
              rmdir(directory.path)==0 else{throw UpdateError.invalidTransition}
    }
    private static func write(_ data:Data,name:String,dir:Int32)throws {
        let fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,mode_t(0o600))
        guard fd>=0 else{throw UpdateError.invalidTransition}
        defer{close(fd)}
        guard fchmod(fd,0o600)==0 else{throw UpdateError.invalidTransition}
        try data.withUnsafeBytes{raw in
            guard let base=raw.baseAddress else{throw UpdateError.invalidConfiguration}
            var offset=0
            while offset<raw.count {
                let n=Darwin.write(fd,base.advanced(by:offset),raw.count-offset)
                if n<0 && errno==EINTR{continue}
                guard n>0 else{throw UpdateError.invalidTransition};offset+=n
            }
        }
        guard fsync(fd)==0 else{throw UpdateError.invalidTransition}
    }
    /// Host creates only a fresh private directory. It must retain exact raw
    /// evidence until the helper finishes or recovery is resolved.
    static func write(authorization:Data,manifest:Data,asset:Data,maximumAssetBytes:Int)throws->URL {
        try checkLimit(maximumAssetBytes)
        guard !authorization.isEmpty,authorization.count<=metadataLimit,!manifest.isEmpty,manifest.count<=metadataLimit,
              !asset.isEmpty,asset.count<=maximumAssetBytes else{throw UpdateError.invalidConfiguration}
        var template=Array("/tmp/verqod-material-XXXXXX".utf8CString)
        guard let p=mkdtemp(&template) else{throw UpdateError.invalidTransition}
        let root=URL(fileURLWithPath:String(cString:p)).resolvingSymlinksInPath()
        var success=false
        defer{if !success{rmdir(root.path)}}
        let fd=try directoryFD(root)
        defer{if !success{for name in names{unlinkat(fd,name,0)}};close(fd)}
        try write(authorization,name:"authorization.json",dir:fd)
        try write(manifest,name:"manifest.json",dir:fd)
        try write(asset,name:"asset.aar",dir:fd)
        guard fsync(fd)==0 else{throw UpdateError.invalidTransition}
        try exactNames(fd)
        success=true;return root
    }
}
