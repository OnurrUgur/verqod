import Foundation
import Darwin

/// Private one-shot Unix socket transport for helper/candidate handshakes.
/// File permissions and path checks are only transport hygiene; actual
/// authorization always requires the kernel peer and signed-code checks.
enum LocalUpdateSocket {
    private static func address(_ path:String)throws->sockaddr_un {
        var addr=sockaddr_un()
        let c=Array(path.utf8CString)
        guard !path.contains("\0"),c.count<=MemoryLayout.size(ofValue:addr.sun_path) else{throw UpdateError.invalidConfiguration}
        addr.sun_family=sa_family_t(AF_UNIX);addr.sun_len=UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of:&addr.sun_path){$0.copyBytes(from:c.map{UInt8(bitPattern:$0)})}
        return addr
    }
    private static func configure(_ fd:Int32,nonblocking:Bool=true)throws {
        let flags=fcntl(fd,F_GETFL)
        guard flags>=0,fcntl(fd,F_SETFD,FD_CLOEXEC)==0,fcntl(fd,F_SETFL,nonblocking ? flags|O_NONBLOCK : flags & ~O_NONBLOCK)==0
            else{throw UpdateError.invalidTransition}
    }
    private static func deadline(_ ms:Int,maximum:Int=30_000)throws->UInt64 {
        guard (1...maximum).contains(ms) else{throw UpdateError.invalidConfiguration}
        return DispatchTime.now().uptimeNanoseconds+UInt64(ms)*1_000_000
    }
    private static func wait(_ fd:Int32,events:Int16,until limit:UInt64)throws {
        while true {
            let now=DispatchTime.now().uptimeNanoseconds
            guard now<limit else{throw UpdateError.invalidTransition}
            var p=pollfd(fd:fd,events:events,revents:0)
            let status=poll(&p,1,Int32((limit-now+999_999)/1_000_000))
            if status<0 && errno==EINTR{continue}
            guard status==1,p.revents&events != 0 else{throw UpdateError.invalidTransition}
            return
        }
    }
    private static func rootInfo(_ path:String)throws->stat {
        let root=URL(fileURLWithPath:path).deletingLastPathComponent()
        let file=URL(fileURLWithPath:path)
        var st=stat(),node=stat()
        guard file.lastPathComponent=="s",root.lastPathComponent.hasPrefix("verqod-"),
              root.path==root.standardizedFileURL.path,root.path==root.resolvingSymlinksInPath().path,
              lstat(root.path,&st)==0,st.st_mode&S_IFMT==S_IFDIR,st.st_uid==geteuid(),
              st.st_mode&0o777==0o700,
              lstat(path,&node)==0,node.st_mode&S_IFMT==S_IFSOCK,node.st_uid==geteuid(),
              node.st_mode&0o777==0o600
            else{throw UpdateError.invalidSignature}
        return st
    }
    static func connect(to path:String,timeoutMilliseconds:Int)throws->Int32 {
        let until=try deadline(timeoutMilliseconds)
        let before=try rootInfo(path)
        var addr=try address(path)
        let fd=Darwin.socket(AF_UNIX,SOCK_STREAM,0)
        guard fd>=0 else{throw UpdateError.invalidTransition}
        var keep=false
        defer{if !keep{close(fd)}}
        try configure(fd)
        let result=withUnsafePointer(to:&addr){$0.withMemoryRebound(to:sockaddr.self,capacity:1){Darwin.connect(fd,$0,socklen_t(MemoryLayout<sockaddr_un>.size))}}
        if result<0 {
            guard errno==EINPROGRESS || errno==EAGAIN else{throw UpdateError.invalidTransition}
            try wait(fd,events:Int16(POLLOUT),until:until)
            var error:Int32=0,length=socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&length)==0,error==0 else{throw UpdateError.invalidTransition}
        }
        let after=try rootInfo(path)
        guard before.st_dev==after.st_dev,before.st_ino==after.st_ino else{throw UpdateError.invalidSignature}
        keep=true;return fd
    }

    final class Listener {
        let path:String
        private let root:String
        private let fd:Int32
        private let rootDevice:dev_t
        private let rootInode:ino_t
        private let socketInode:ino_t
        init()throws {
            var template=Array("/tmp/verqod-XXXXXX".utf8CString)
            guard let p=mkdtemp(&template) else{throw UpdateError.invalidTransition}
            let root=URL(fileURLWithPath:String(cString:p)).resolvingSymlinksInPath().path
            let path=root+"/s"
            var keep=false
            defer{if !keep{unlink(path);rmdir(root)}}
            var addr=try LocalUpdateSocket.address(path)
            let fd=Darwin.socket(AF_UNIX,SOCK_STREAM,0)
            guard fd>=0 else{throw UpdateError.invalidTransition}
            defer{if !keep{close(fd)}}
            try LocalUpdateSocket.configure(fd)
            let result=withUnsafePointer(to:&addr){$0.withMemoryRebound(to:sockaddr.self,capacity:1){Darwin.bind(fd,$0,socklen_t(MemoryLayout<sockaddr_un>.size))}}
            guard result==0,chmod(path,0o600)==0,listen(fd,1)==0 else{throw UpdateError.invalidTransition}
            let st=try LocalUpdateSocket.rootInfo(path)
            var node=stat()
            guard lstat(path,&node)==0 else{throw UpdateError.invalidTransition}
            self.root=root;self.path=path;self.fd=fd
            rootDevice=st.st_dev;rootInode=st.st_ino;socketInode=node.st_ino
            keep=true
        }
        deinit {
            close(fd)
            var st=stat(),node=stat()
            // Never recursively remove a directory or clean up a replaced socket.
            if lstat(root,&st)==0,st.st_mode&S_IFMT==S_IFDIR,st.st_uid==geteuid(),
               st.st_dev==rootDevice,st.st_ino==rootInode,
               lstat(path,&node)==0,node.st_mode&S_IFMT==S_IFSOCK,node.st_ino==socketInode,
               node.st_dev==rootDevice {
                unlink(path);rmdir(root)
            }
        }
        func accept(timeoutMilliseconds:Int,whileWaiting:(()throws->Void)?=nil)throws->Int32 {
            let until=try LocalUpdateSocket.deadline(timeoutMilliseconds,maximum:UpdateTiming.longestMilliseconds)
            while true {
                if let whileWaiting {
                    try whileWaiting()
                    let now=DispatchTime.now().uptimeNanoseconds
                    guard now<until else{throw UpdateError.invalidTransition}
                    var p=pollfd(fd:fd,events:Int16(POLLIN),revents:0)
                    let status=poll(&p,1,Int32(min(100,(until-now+999_999)/1_000_000)))
                    if status==0 || (status<0 && errno==EINTR){continue}
                    guard status==1,p.revents&Int16(POLLIN) != 0 else{throw UpdateError.invalidTransition}
                    try whileWaiting()
                }else{try LocalUpdateSocket.wait(fd,events:Int16(POLLIN),until:until)}
                let client=Darwin.accept(fd,nil,nil)
                if client<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK){continue}
                guard client>=0 else{throw UpdateError.invalidTransition}
                do{try LocalUpdateSocket.configure(client,nonblocking:false);return client}
                catch{close(client);throw error}
            }
        }
    }
}
