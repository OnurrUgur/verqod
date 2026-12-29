import Foundation
import Security
import Darwin

/// Internal launch primitive experiment: start a verified inert health probe
/// suspended, check the actual child code before resuming, and never deliver
/// any capability before that check. Not a production host/helper session.
enum SignedLaunchProbe {
    static func runHealth(at app:URL,policy:ApplicationBundlePolicy,expectedCodeID:String)throws->String {
        let evidence=try NotarizedApplicationVerifier.verify(at:app,policy:policy)
        guard expectedCodeID.utf8.count==40,
              expectedCodeID.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}),
              evidence.bundle.codeID==expectedCodeID else{throw UpdateError.invalidSignature}
        let exec=app.appendingPathComponent("Contents/MacOS").appendingPathComponent(policy.executable).path
        var attr:posix_spawnattr_t?, actions:posix_spawn_file_actions_t?
        guard posix_spawnattr_init(&attr)==0 else{throw UpdateError.invalidTransition}
        defer{posix_spawnattr_destroy(&attr)}
        guard posix_spawn_file_actions_init(&actions)==0 else{throw UpdateError.invalidTransition}
        defer{posix_spawn_file_actions_destroy(&actions)}
        guard posix_spawnattr_setflags(&attr,Int16(POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_CLOEXEC_DEFAULT))==0
              else{throw UpdateError.invalidTransition}
        var fds=[Int32](repeating:-1,count:2)
        guard pipe(&fds)==0 else{throw UpdateError.invalidTransition}
        var writerOpen=true
        defer{close(fds[0]);if writerOpen{close(fds[1])}}
        guard posix_spawn_file_actions_adddup2(&actions,fds[1],STDOUT_FILENO)==0,
              posix_spawn_file_actions_adddup2(&actions,fds[1],STDERR_FILENO)==0,
              posix_spawn_file_actions_addclose(&actions,fds[0])==0,
              posix_spawn_file_actions_addclose(&actions,fds[1])==0 else{throw UpdateError.invalidTransition}
        var argv=[strdup(exec),strdup("--health"),nil]
        var env=[strdup("PATH=/usr/bin:/bin"),strdup("LC_ALL=C"),nil]
        defer{for p in argv{free(p)};for p in env{free(p)}}
        guard argv[0] != nil,argv[1] != nil,env[0] != nil,env[1] != nil else {throw UpdateError.invalidTransition}
        var pid:pid_t=0
        guard posix_spawn(&pid,exec,&actions,&attr,&argv,&env)==0,pid>0 else{throw UpdateError.invalidTransition}
        close(fds[1]);writerOpen=false
        var reaped=false,status:Int32=0
        defer{
            if !reaped {kill(pid,SIGKILL);while waitpid(pid,&status,0)<0 && errno==EINTR{}}
        }
        // A PID we spawned and haven't reaped cannot be reused. The child
        // hasn't run user code because START_SUSPENDED was requested.
        let state=waitpid(pid,&status,WNOHANG)
        if state==pid {reaped=true;throw UpdateError.invalidSignature}
        guard state==0 else {throw UpdateError.invalidSignature}
        let identity=try OfficialIdentity(teamID:policy.teamID,bundleID:policy.bundleID)
        let exact="(\(identity.requirement)) and cdhash H\"\(expectedCodeID)\""
        var guest:SecCode?,req:SecRequirement?
        guard SecRequirementCreateWithString(exact as CFString,[],&req)==errSecSuccess,let req,
              SecCodeCopyGuestWithAttributes(nil,[kSecGuestAttributePid:pid] as CFDictionary,[],&guest)==errSecSuccess,let guest,
              SecCodeCheckValidity(guest,[],req)==errSecSuccess else {throw UpdateError.invalidSignature}
        guard kill(pid,SIGCONT)==0 else{throw UpdateError.invalidTransition}
        let deadline=DispatchTime.now().uptimeNanoseconds+5_000_000_000
        var output=Data(),buffer=[UInt8](repeating:0,count:256)
        while DispatchTime.now().uptimeNanoseconds<deadline {
            var readPoll=pollfd(fd:fds[0],events:Int16(POLLIN),revents:0)
            let n=poll(&readPoll,1,30)
            if n<0 && errno==EINTR{continue}
            if n>0 && readPoll.revents & Int16(POLLIN) != 0 {
                let count=buffer.withUnsafeMutableBytes{Darwin.read(fds[0],$0.baseAddress,$0.count)}
                guard count>=0,output.count+count<=1024 else {throw UpdateError.invalidTransition}
                output.append(contentsOf:buffer.prefix(count))
            }
            let done=waitpid(pid,&status,WNOHANG)
            if done==pid {
                reaped=true
                guard status==0 else{throw UpdateError.invalidTransition}
                var pollFinal=pollfd(fd:fds[0],events:Int16(POLLIN),revents:0)
                if poll(&pollFinal,1,0)>0 && pollFinal.revents & Int16(POLLIN) != 0 {
                    let count=buffer.withUnsafeMutableBytes{Darwin.read(fds[0],$0.baseAddress,$0.count)}
                    guard count>=0,output.count+count<=1024 else{throw UpdateError.invalidTransition}
                    output.append(contentsOf:buffer.prefix(count))
                }
                return String(decoding:output,as:UTF8.self)
            }
            guard done==0 || errno==EINTR else{throw UpdateError.invalidTransition}
        }
        throw UpdateError.invalidTransition
    }
}
