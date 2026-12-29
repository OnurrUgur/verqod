import Foundation
import Security
import Darwin

/// Only the owned-child launch session constructs this after observing the
/// child reaped while the signed host process still lives. It carries the
/// precise drain ticket, not a caller-provided boolean.
struct VerifiedHelperStoppedBeforeHostExit {
    let drain:UpdateAdmissionGate.Drain
    fileprivate init(drain:UpdateAdmissionGate.Drain){self.drain=drain}
}

struct NestedHelperIdentity {
    let executable:URL
    let requirement:String
    let codeID:String

    /// Verify the real running signed host and its sealed nested helper pin.
    /// Never accept a helper path, signing requirement or hash from a feed.
    static func fromRunningHost(policy:ApplicationBundlePolicy,helperName:String,helperExecutable:String,helperIdentifier:String)throws->Self {
        let app=Bundle.main.bundleURL.standardizedFileURL
        let host=try NotarizedApplicationVerifier.verify(at:app,policy:policy)
        let official=try OfficialIdentity(teamID:policy.teamID,bundleID:policy.bundleID)
        let exact="(\(official.requirement)) and cdhash H\"\(host.bundle.codeID)\""
        var selfCode:SecCode?,requirement:SecRequirement?
        guard SecRequirementCreateWithString(exact as CFString,[],&requirement)==errSecSuccess,let requirement,
              SecCodeCopySelf([],&selfCode)==errSecSuccess,let selfCode,SecCodeCheckValidity(selfCode,[],requirement)==errSecSuccess
              else{throw UpdateError.invalidSignature}
        return try verify(inHost:app,policy:policy,helperName:helperName,helperExecutable:helperExecutable,helperIdentifier:helperIdentifier)
    }

    static func verify(inHost app:URL,policy:ApplicationBundlePolicy,helperName:String,helperExecutable:String,helperIdentifier:String,expectedConfiguration:VerqodConfiguration?=nil,satisfiableFloors:(epoch:UInt64,sequence:UInt64)?=nil,requireSealedConfiguration:Bool=false)throws->Self {
        let safeName:(String)->Bool={name in
            !name.isEmpty && name.utf8.count<=128 && name != "." && name != ".." &&
            name.utf8.allSatisfy({(48...57).contains($0)||(65...90).contains($0)||(97...122).contains($0)||[45,46,95].contains($0)})
        }
        guard safeName(helperName),helperName.hasSuffix(".app"),safeName(helperExecutable),helperIdentifier != policy.bundleID
            else{throw UpdateError.invalidConfiguration}
        let host=try ApplicationBundleVerifier.verify(at:app,policy:policy)
        let official=try OfficialIdentity(teamID:policy.teamID,bundleID:policy.bundleID)
        let exact=SignedSlices.requirement(official.requirement,codeIDs:host.sliceCodeIDs)
        var codeHost:SecStaticCode?,requirement:SecRequirement?,info:CFDictionary?
        guard SecRequirementCreateWithString(exact as CFString,[],&requirement)==errSecSuccess,let requirement,
              SecStaticCodeCreateWithPath(app as CFURL,[],&codeHost)==errSecSuccess,let codeHost,
              SecStaticCodeCheckValidity(codeHost,SecCSFlags(rawValue:kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSRestrictSymlinks | kSecCSRestrictSidebandData),requirement)==errSecSuccess,
              SecCodeCopySigningInformation(codeHost,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let values=info as? [String:Any],let plist=values[kSecCodeInfoPList as String] as? [String:Any]
            else{throw UpdateError.invalidSignature}
        let helperApp=app.appendingPathComponent("Contents/Helpers").appendingPathComponent(helperName)
        // Developer ID DPK helper requires its own signed .app and embedded
        // provisioning profile. A loose binary cannot be the production owner.
        let executable=helperApp.appendingPathComponent("Contents/MacOS").appendingPathComponent(helperExecutable)
        var node=stat()
        guard executable.path==executable.resolvingSymlinksInPath().standardizedFileURL.path,
              lstat(executable.path,&node)==0,node.st_mode&S_IFMT==S_IFREG,node.st_uid==geteuid(),node.st_nlink==1
            else{throw UpdateError.invalidSignature}
        // A helper for fewer processors than the app would strand some users.
        let processors=try ProgramFile.runnableProcessors(of:executable)
        guard processors==Set(host.sliceCodeIDs.keys) else{throw UpdateError.unsupportedBuild}
        let slices=try SignedSlices.information(of:helperApp,processors:processors)
        let codeIDs=slices.compactMapValues(SignedSlices.codeID)
        guard codeIDs.count==processors.count,HelperPin.matches(plist[HelperPin.field],codeIDs:codeIDs),
              let running=Processor.running,let codeID=codeIDs[running] else{throw UpdateError.invalidSignature}
        let profile=helperApp.appendingPathComponent("Contents/embedded.provisionprofile")
        var profileNode=stat()
        guard profile.path==profile.resolvingSymlinksInPath().standardizedFileURL.path,
              lstat(profile.path,&profileNode)==0,profileNode.st_mode&S_IFMT==S_IFREG,profileNode.st_uid==geteuid(),
              profileNode.st_nlink==1,(1...1_048_576).contains(profileNode.st_size) else{throw UpdateError.invalidSignature}
        let helper=try OfficialIdentity(teamID:policy.teamID,bundleID:helperIdentifier)
        let helperExact=SignedSlices.requirement(helper.requirement,codeIDs:codeIDs)
        var code:SecStaticCode?,req:SecRequirement?
        guard SecRequirementCreateWithString(helperExact as CFString,[],&req)==errSecSuccess,let req,
              SecStaticCodeCreateWithPath(helperApp as CFURL,[],&code)==errSecSuccess,let code,
              SecStaticCodeCheckValidity(code,SecCSFlags(rawValue:kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSRestrictSymlinks | kSecCSRestrictSidebandData),req)==errSecSuccess
            else{throw UpdateError.invalidSignature}
        for helperValues in slices.values {
            guard let signingFlags=(helperValues[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
                  signingFlags & SecCodeSignatureFlags.runtime.rawValue != 0,
                  helperValues[kSecCodeInfoTimestamp as String] is Date,
                  let entitlementValues=helperValues[kSecCodeInfoEntitlementsDict as String] as? [String:Any],
                  Self.validHelperEntitlements(entitlementValues,teamID:policy.teamID,helperIdentifier:helperIdentifier),
                  let helperPlist=helperValues[kSecCodeInfoPList as String] as? [String:Any],
                  helperPlist["CFBundleIdentifier"] as? String==helperIdentifier,
                  helperPlist["CFBundleExecutable"] as? String==helperExecutable,
                  helperPlist["CFBundlePackageType"] as? String=="APPL",
                  Self.matchesSealedConfiguration(host:plist,helper:helperPlist,policy:policy,helperIdentifier:helperIdentifier,expected:expectedConfiguration,satisfiableFloors:satisfiableFloors,required:requireSealedConfiguration),
                  let certificates=helperValues[kSecCodeInfoCertificates as String] as? [SecCertificate],let leaf=certificates.first,
                  let main=helperValues[kSecCodeInfoMainExecutable as String] as? URL,main.standardizedFileURL.path==executable.path
                else{throw UpdateError.invalidSignature}
            try verifyProfile(profile,teamID:policy.teamID,helperIdentifier:helperIdentifier,certificate:SecCertificateCopyData(leaf) as Data)
        }
        return Self(executable:executable,requirement:helper.requirement,codeID:codeID)
    }
    /// If integration uses a sealed plist policy, host and helper must
    /// agree. The currently running trusted configuration additionally pins
    /// root and transport policy across the candidate version/build change.
    static func matchesSealedConfiguration(host:[String:Any],helper:[String:Any],policy:ApplicationBundlePolicy,
                                           helperIdentifier:String,expected:VerqodConfiguration?,satisfiableFloors:(epoch:UInt64,sequence:UInt64)?=nil,required:Bool=false)->Bool {
        let h=host["VerqodConfiguration"],g=helper["VerqodConfiguration"]
        // Generic integrations may compile policy into both executable
        // binaries rather than using signed plist configuration.
        if h==nil && g==nil {return !required}
        guard let h=h as? [String:Any],let g=g as? [String:Any],
              NSDictionary(dictionary:h).isEqual(to:g),
              h["TeamID"] as? String==policy.teamID,h["HostBundleIdentifier"] as? String==policy.bundleID,
              h["HostExecutable"] as? String==policy.executable,h["HostVersion"] as? String==policy.version,
              h["HostBuild"] as? UInt64==policy.build,h["HelperIdentifier"] as? String==helperIdentifier,
              let entitlements=h["HostEntitlements"] as? [String:Any],policy.matchesEncodedEntitlements(entitlements) else{return false}
        guard let expected else{return true}
        return h["RootPublicKey"] as? String==expected.rootPublicKey.base64EncodedString() &&
            raisesOrKeepsFloors(h,expected:expected,candidateBuild:policy.build,satisfiableFloors:satisfiableFloors) &&
            h["ReleaseBase"] as? String==expected.releaseBase && h["AssetPrefix"] as? String==expected.assetPrefix &&
            h["MetadataOrigin"] as? String==expected.metadataOrigin &&
            h["AuthorizationURL"] as? String==expected.authorizationSpec.endpoint.absoluteString &&
            h["ManifestURL"] as? String==expected.manifestSpec.endpoint.absoluteString &&
            Set(h["AssetRedirectHosts"] as? [String] ?? [])==expected.redirectHosts
    }
    /// Security floors are monotonic: a later release may raise them, never
    /// lower them. A candidate whose own build is below the launchable floor
    /// it declares could never run, and one whose epoch or sequence floor the
    /// authorization installing it does not meet would refuse its own feed.
    /// Both are refused before replacement.
    static func raisesOrKeepsFloors(_ candidate:[String:Any],expected:VerqodConfiguration,candidateBuild:UInt64,
                                    satisfiableFloors:(epoch:UInt64,sequence:UInt64)?=nil)->Bool {
        guard let epoch=candidate["MinimumEpoch"] as? UInt64,
              let sequence=candidate["MinimumSequence"] as? UInt64,
              let launchable=candidate["MinimumLaunchableBuild"] as? UInt64 else{return false}
        if let limit=satisfiableFloors,epoch>limit.epoch || sequence>limit.sequence {return false}
        return epoch>=expected.minimumEpoch && sequence>=expected.minimumSequence &&
            launchable>=expected.minimumLaunchableBuild && launchable<=candidateBuild
    }
    /// The profile is itself CMS-signed and sealed inside the helper. Check
    /// signature/trust, exact team/application identity, current validity and
    /// leaf signing certificate. The profile may grant team wildcard, but the
    /// actual signed executable entitlements above must be strictly isolated.
    private static func verifyProfile(_ url:URL,teamID:String,helperIdentifier:String,certificate:Data)throws {
        let fd=open(url.path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
        guard fd>=0 else{throw UpdateError.invalidSignature}
        defer{close(fd)}
        var st=stat()
        guard fstat(fd,&st)==0,st.st_mode&S_IFMT==S_IFREG,st.st_uid==geteuid(),st.st_nlink==1,
              (1...1_048_576).contains(st.st_size) else{throw UpdateError.invalidSignature}
        var data=Data(count:Int(st.st_size))
        try data.withUnsafeMutableBytes{raw in
            var offset=0
            while offset<raw.count {
                let n=Darwin.read(fd,raw.baseAddress!.advanced(by:offset),raw.count-offset)
                if n<0 && errno==EINTR{continue}
                guard n>0 else{throw UpdateError.invalidSignature};offset+=n
            }
        }
        var extra:UInt8=0
        guard Darwin.read(fd,&extra,1)==0 else{throw UpdateError.invalidSignature}
        var decoder:CMSDecoder?,content:CFData?
        guard CMSDecoderCreate(&decoder)==errSecSuccess,let decoder,
              data.withUnsafeBytes({CMSDecoderUpdateMessage(decoder,$0.baseAddress!,$0.count)})==errSecSuccess,
              CMSDecoderFinalizeMessage(decoder)==errSecSuccess else{throw UpdateError.invalidSignature}
        var status=CMSSignerStatus(rawValue:0)!
        guard CMSDecoderCopySignerStatus(decoder,0,SecPolicyCreateBasicX509(),true,&status,nil,nil)==errSecSuccess,
            status.rawValue==1,CMSDecoderCopyContent(decoder,&content)==errSecSuccess,let content,
            let values=try PropertyListSerialization.propertyList(from:content as Data,options:[],format:nil) as? [String:Any],
            profileMatches(values,teamID:teamID,helperIdentifier:helperIdentifier,certificate:certificate,now:Date())
            else{throw UpdateError.invalidSignature}
    }
    static func profileMatches(_ values:[String:Any],teamID:String,helperIdentifier:String,certificate:Data,now:Date)->Bool {
        let group=teamID+"."+helperIdentifier
        guard values["TeamIdentifier"] as? [String]==[teamID],
              (values["Platform"] as? [String])?.contains("OSX")==true,
              let expiry=values["ExpirationDate"] as? Date,expiry>now,
              (values["DeveloperCertificates"] as? [Data])?.contains(certificate)==true,
              let entitlements=values["Entitlements"] as? [String:Any],
              entitlements["com.apple.application-identifier"] as? String==group,
              entitlements["com.apple.developer.team-identifier"] as? String==teamID,
              let groups=entitlements["keychain-access-groups"] as? [String],
              groups.contains(group) || groups.contains(teamID+".*") else{return false}
        return true
    }

    static func validHelperEntitlements(_ values:[String:Any],teamID:String,helperIdentifier:String)->Bool {
        let group=teamID+"."+helperIdentifier
        let allowed:Set<String>=["com.apple.application-identifier","keychain-access-groups","com.apple.developer.team-identifier"]
        return Set(values.keys).isSubset(of:allowed) &&
            values["com.apple.application-identifier"] as? String==group &&
            values["keychain-access-groups"] as? [String]==[group] &&
            (values["com.apple.developer.team-identifier"]==nil || values["com.apple.developer.team-identifier"] as? String==teamID)
    }

}

/// Owns precisely one child created suspended. User consent and a sealed
/// admission drain must precede start; the explicit gate handoff is authorized
/// immediately before the HMAC confirmation. No long-lived daemon/elevation.
final class OneShotHelperSession {
    let transaction:UUID
    private let pid:pid_t
    private let gate:UpdateAdmissionGate
    private let drain:UpdateAdmissionGate.Drain
    private let lock=NSLock()
    private var authenticated=false
    private var released=false
    private var reaped=false
    private init(pid:pid_t,transaction:UUID,gate:UpdateAdmissionGate,drain:UpdateAdmissionGate.Drain){
        self.pid=pid;self.transaction=transaction;self.gate=gate;self.drain=drain
    }
    deinit{
        lock.lock();let shouldAbort = !released && !reaped;lock.unlock()
        if shouldAbort { _=abortWhileHostAlive() }
    }

    static func start(policy:ApplicationBundlePolicy,helperName:String,helperExecutable:String,helperIdentifier:String,
                      release:VerifiedRelease,materialDirectory:URL,transaction:UUID,
                      gate:UpdateAdmissionGate,drain:UpdateAdmissionGate.Drain)throws->OneShotHelperSession {
        do {
            guard release.manifest.product==policy.bundleID,
                  release.isFresh(at:Int64(Date().timeIntervalSince1970)) else{throw UpdateError.invalidValidity}
            let helper=try NestedHelperIdentity.fromRunningHost(policy:policy,helperName:helperName,helperExecutable:helperExecutable,helperIdentifier:helperIdentifier)
            var st=stat()
            guard materialDirectory.isFileURL,materialDirectory.path==materialDirectory.resolvingSymlinksInPath().standardizedFileURL.path,
                  lstat(materialDirectory.path,&st)==0,st.st_mode&S_IFMT==S_IFDIR,st.st_uid==geteuid(),st.st_mode&0o777==0o700
                else{throw UpdateError.invalidConfiguration}
            return try launch(helper:helper,transaction:transaction,releaseDigest:release.authenticatedPayloadDigest,
                              extraArguments:[transaction.uuidString,materialDirectory.path],gate:gate,drain:drain,
                              readyTimeoutMilliseconds:UpdateTiming.preparationMilliseconds(release.manifest.assetSize),assetBytes:release.manifest.assetSize)
        }catch{_=gate.cancel(drain);throw error}
    }

    /// Same exact suspended/pinned native launch and fresh authenticated
    /// handshake, but a separate domain-bound operation with no install or
    /// host-exit path. The private gate is only a one-shot confirmation latch.
    static func performControl(configuration:VerqodConfiguration,operation:VerqodCheckpointOperation,
                               materialDirectory:URL,digest:Data,transaction:UUID=UUID())throws {
        let helper=try NestedHelperIdentity.fromRunningHost(policy:configuration.hostPolicy,
            helperName:configuration.helperName,helperExecutable:configuration.helperExecutable,helperIdentifier:configuration.helperIdentifier)
        let gate=UpdateAdmissionGate()
        guard let drain=gate.beginDrain(),gate.seal(drain) else{throw UpdateError.invalidTransition}
        let session=try launch(helper:helper,transaction:transaction,releaseDigest:digest,
            extraArguments:["--verqod-checkpoint-control",transaction.uuidString,materialDirectory.path,operation.rawValue],
            gate:gate,drain:drain,readyTimeoutMilliseconds:180_000)
        try session.requireControlExit()
    }

    private func requireControlExit()throws {
        let deadline=DispatchTime.now().uptimeNanoseconds+5_000_000_000
        while DispatchTime.now().uptimeNanoseconds<deadline {
            var status:Int32=0
            let result=waitpid(pid,&status,WNOHANG)
            if result==pid {
                lock.lock();reaped=true;lock.unlock()
                guard status&0x7f==0,(status>>8)&0xff==0 else{throw UpdateError.checkpointUnavailable}
                return
            }
            if result<0 && errno==EINTR{continue}
            guard result==0 else{throw UpdateError.checkpointUnavailable}
            Thread.sleep(forTimeInterval:0.05)
        }
        _=abortWhileHostAlive()
        throw UpdateError.checkpointUnavailable
    }

    #if DEBUG
    static func launchFixture(executable:URL,requirement:String,codeID:String,transaction:UUID,releaseDigest:Data,
                              gate:UpdateAdmissionGate,drain:UpdateAdmissionGate.Drain)throws->OneShotHelperSession {
        do {
            return try launch(helper:NestedHelperIdentity(executable:executable,requirement:requirement,codeID:codeID),
                              transaction:transaction,releaseDigest:releaseDigest,extraArguments:[],gate:gate,drain:drain)
        }catch{_=gate.cancel(drain);throw error}
    }
    #endif

    private static func verifySuspended(pid:pid_t,helper:NestedHelperIdentity)throws {
        guard helper.codeID.utf8.count==40,helper.codeID.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)})
            else{throw UpdateError.invalidConfiguration}
        let exact="(\(helper.requirement)) and cdhash H\"\(helper.codeID)\""
        var guest:SecCode?,staticCode:SecStaticCode?,req:SecRequirement?,info:CFDictionary?
        guard SecRequirementCreateWithString(exact as CFString,[],&req)==errSecSuccess,let req,
              SecCodeCopyGuestWithAttributes(nil,[kSecGuestAttributePid:pid] as CFDictionary,[],&guest)==errSecSuccess,let guest,
              SecCodeCheckValidity(guest,[],req)==errSecSuccess,
              SecCodeCopyStaticCode(guest,[],&staticCode)==errSecSuccess,let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let observed=(info as? [String:Any])?[kSecCodeInfoMainExecutable as String] as? URL,
              observed.standardizedFileURL.path==helper.executable.standardizedFileURL.path
            else{throw UpdateError.invalidSignature}
    }

    private static func launch(helper:NestedHelperIdentity,transaction:UUID,releaseDigest:Data,extraArguments:[String],
                               gate:UpdateAdmissionGate,drain:UpdateAdmissionGate.Drain,readyTimeoutMilliseconds:Int=2000,assetBytes:UInt64=0)throws->OneShotHelperSession {
        let listener=try LocalUpdateSocket.Listener()
        let challenge=try PeerChallenge(transaction:transaction,releaseDigest:releaseDigest)
        var capability=Data(count:32)
        guard capability.withUnsafeMutableBytes({SecRandomCopyBytes(kSecRandomDefault,32,$0.baseAddress!)})==errSecSuccess
            else{throw UpdateError.invalidConfiguration}
        var fds=[Int32](repeating:-1,count:2)
        guard pipe(&fds)==0 else{throw UpdateError.invalidTransition}
        var rd=true,wr=true
        defer{if rd{close(fds[0])};if wr{close(fds[1])}}
        guard fds.allSatisfy({$0>STDERR_FILENO}),fcntl(fds[0],F_SETFD,FD_CLOEXEC)==0,
              fcntl(fds[1],F_SETFD,FD_CLOEXEC)==0,fcntl(fds[1],F_SETNOSIGPIPE,1)==0 else{throw UpdateError.invalidTransition}
        var attr:posix_spawnattr_t?,actions:posix_spawn_file_actions_t?
        guard posix_spawnattr_init(&attr)==0 else{throw UpdateError.invalidTransition}
        defer{posix_spawnattr_destroy(&attr)}
        guard posix_spawn_file_actions_init(&actions)==0 else{throw UpdateError.invalidTransition}
        defer{posix_spawn_file_actions_destroy(&actions)}
        guard posix_spawnattr_setflags(&attr,Int16(POSIX_SPAWN_START_SUSPENDED|POSIX_SPAWN_CLOEXEC_DEFAULT))==0,
              posix_spawn_file_actions_adddup2(&actions,fds[0],STDIN_FILENO)==0,
              posix_spawn_file_actions_addclose(&actions,fds[0])==0,
              posix_spawn_file_actions_addclose(&actions,fds[1])==0 else{throw UpdateError.invalidTransition}
        var argv=([helper.executable.path,listener.path]+extraArguments).map{strdup($0)}+[nil]
        var env=[strdup("PATH=/usr/bin:/bin"),strdup("LC_ALL=C"),nil]
        defer{for p in argv{free(p)};for p in env{free(p)}}
        guard argv.dropLast().allSatisfy({$0 != nil}),env.dropLast().allSatisfy({$0 != nil}) else{throw UpdateError.invalidTransition}
        // The same half as this process: the hash checked below belongs to it.
        guard var processor=Processor.running?.cpuType,posix_spawnattr_setbinpref_np(&attr,1,&processor,nil)==0 else{throw UpdateError.invalidTransition}
        var pid:pid_t=0
        guard posix_spawn(&pid,helper.executable.path,&actions,&attr,&argv,&env)==0,pid>0 else{throw UpdateError.invalidTransition}
        let session=OneShotHelperSession(pid:pid,transaction:transaction,gate:gate,drain:drain)
        var success=false
        defer{if !success{_=session.abortWhileHostAlive()}}
        close(fds[0]);rd=false
        var status:Int32=0
        let state=waitpid(pid,&status,WNOHANG)
        if state==pid{session.reaped=true;_=gate.cancel(drain);throw UpdateError.invalidSignature}
        guard state==0 else{throw UpdateError.invalidSignature}
        try verifySuspended(pid:pid,helper:helper)
        // Bounds and ownership: zero capability bytes are delivered before
        // dynamic exact child verification while the child is suspended.
        guard capability.withUnsafeBytes({Darwin.write(fds[1],$0.baseAddress,32)})==32 else{throw UpdateError.invalidTransition}
        close(fds[1]);wr=false
        guard kill(pid,SIGCONT)==0 else{throw UpdateError.invalidTransition}
        let fd=try listener.accept(timeoutMilliseconds:20_000+UpdateTiming.extraMilliseconds(assetBytes),whileWaiting:{
            var status:Int32=0
            var result:pid_t
            repeat {result=waitpid(pid,&status,WNOHANG)} while result<0 && errno==EINTR
            if result==pid {session.reaped=true;throw UpdateError.invalidTransition}
            guard result==0 else{throw UpdateError.invalidTransition}
        })
        defer{close(fd)}
        let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:helper.requirement,codeID:helper.codeID,
                                           expectedExecutable:helper.executable)
        try challenge.authenticate(fd:fd,secret:capability,peer:peer,readyTimeoutMilliseconds:readyTimeoutMilliseconds,wireTimeoutMilliseconds:readyTimeoutMilliseconds>2000 ? 10_000:2000,beforeConfirmation:{
            guard gate.authorizeHandoff(drain) else{throw UpdateError.invalidTransition}
        })
        session.authenticated=true
        success=true
        return session
    }

    /// Stop only our unreaped child, while this host still lives. The actual
    /// helper cannot have swapped before its authenticated host exit watcher.
    /// A lost process identity or unobservable exit leaves admission sealed.
    func abortWhileHostAlive()->Bool {
        lock.lock();defer{lock.unlock()}
        if !reaped {
            var status:Int32=0
            let initial=waitpid(pid,&status,WNOHANG)
            if initial==pid{reaped=true}
            else if initial==0 {
                guard kill(pid,SIGKILL)==0 || errno==ESRCH else{return false}
                let until=DispatchTime.now().uptimeNanoseconds+2_000_000_000
                while DispatchTime.now().uptimeNanoseconds<until {
                    let result=waitpid(pid,&status,WNOHANG)
                    if result==pid{reaped=true;break}
                    guard result==0 || errno==EINTR else{return false}
                    Thread.sleep(forTimeInterval:0.01)
                }
            }else{return false}
        }
        guard reaped else{return false}
        released=false
        return gate.cancel(drain) || gate.abortVerifiedHandoff(VerifiedHelperStoppedBeforeHostExit(drain:drain))
    }

    /// Only call when the user-authorized host is about to terminate. This
    /// relinquishes the automatic abort; the helper still waits for kernel exit.
    func releaseForHostExit()throws {
        lock.lock();defer{lock.unlock()}
        guard authenticated,!released,!reaped else{throw UpdateError.invalidTransition}
        released=true
    }
}
