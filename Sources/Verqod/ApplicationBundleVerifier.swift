import Foundation
import Security
import CoreFoundation
import Darwin

/// Exact signed entitlement values supported by the initial policy.
public enum BundleEntitlementValue: Sendable, Equatable {
    case text(String), flag(Bool), texts([String])
    public static func ==(lhs:Self,rhs:Self) -> Bool {
        switch (lhs,rhs) {
        case (.text(let a),.text(let b)): return a.utf8.elementsEqual(b.utf8)
        case (.flag(let a),.flag(let b)): return a == b
        case (.texts(let a),.texts(let b)): return a.count == b.count && zip(a,b).allSatisfy { $0.0.utf8.elementsEqual($0.1.utf8) }
        default: return false
        }
    }
    fileprivate static func decode(_ values: [String:Any]) throws -> [String:Self] {
        var result: [String:Self] = [:]
        for (key,value) in values {
            if let n=value as? NSNumber, CFGetTypeID(n)==CFBooleanGetTypeID() { result[key] = .flag(n.boolValue) }
            else if let value=value as? String { result[key] = .text(value) }
            else if let value=value as? [String] { result[key] = .texts(value) }
            else { throw UpdateError.invalidSignature }
        }
        return result
    }
}

/// The host must compile its product/team and permitted entitlement policy
/// into trusted code. Do not construct this from network or arbitrary IPC input.
public struct ApplicationBundlePolicy: Sendable {
    public let teamID: String, bundleID: String, version: String, executable: String
    public let build: UInt64
    fileprivate let requirement: String
    fileprivate let entitlements: [String:BundleEntitlementValue]
    public init(teamID:String,bundleID:String,version:String,build:UInt64,executable:String,
                entitlements:[String:BundleEntitlementValue]) throws {
        let id=try OfficialIdentity(teamID:teamID,bundleID:bundleID)
        _ = try StableVersion(version)
        guard build>0,!executable.isEmpty,executable.utf8.count<=128,executable != ".",executable != "..",
              executable.utf8.allSatisfy({(48...57).contains($0)||(65...90).contains($0)||(97...122).contains($0)||[45,46,95].contains($0)})
        else { throw UpdateError.invalidConfiguration }
        let forbidden=["com.apple.security.get-task-allow","get-task-allow",
           "com.apple.security.cs.disable-library-validation","com.apple.security.cs.allow-unsigned-executable-memory",
           "com.apple.security.cs.disable-executable-page-protection","com.apple.security.cs.allow-jit",
           "com.apple.security.cs.allow-dyld-environment-variables"]
        guard forbidden.allSatisfy({entitlements[$0] == nil}) else { throw UpdateError.invalidConfiguration }
        self.teamID=teamID; self.bundleID=bundleID; self.version=version; self.build=build; self.executable=executable
        self.requirement=id.requirement; self.entitlements=entitlements
    }
    func matchesEncodedEntitlements(_ values:[String:Any])->Bool {
        (try? BundleEntitlementValue.decode(values))==entitlements
    }
    /// Candidate policy is derived only from an authenticated release. Product,
    /// Apple identity, executable and entitlements remain compiled host policy.
    func candidatePolicy(for release:VerifiedRelease)throws->Self {
        let manifest=release.manifest
        guard manifest.product==bundleID,manifest.channel=="stable",manifest.build>build,
              try StableVersion(manifest.version)>StableVersion(version) else{throw UpdateError.invalidTransition}
        return try Self(teamID:teamID,bundleID:bundleID,version:manifest.version,build:manifest.build,
                        executable:executable,entitlements:entitlements)
    }
    /// The initial rootless engine deliberately does not widen entitlements,
    /// change main executable or migrate identity during automatic updates.
    func sameSecurityScope(as other:Self)->Bool {
        teamID==other.teamID && bundleID==other.bundleID && executable==other.executable && entitlements==other.entitlements
    }
}

/// A point-in-time, strict Developer ID signature observation. Not a
/// notarization receipt, not a path lease, and not installation authorization.
public struct VerifiedApplicationBundle: Sendable, Equatable {
    public let version: String, teamID: String, bundleID: String, codeID: String
    public let build: UInt64, device: UInt64, inode: UInt64
    /// `codeID` is the half this Mac runs; these are all halves.
    let sliceCodeIDs: [Processor:String]
    /// One text for the whole app, the same whichever half looks at it.
    var wholeCodeID: String {
        sliceCodeIDs.count==1 ? codeID : sliceCodeIDs.map{processor,id in processor.rawValue+"="+id}.sorted().joined(separator:",")
    }
    fileprivate init(policy:ApplicationBundlePolicy, codeID:String, sliceCodeIDs:[Processor:String], device:UInt64, inode:UInt64) {
        version=policy.version; teamID=policy.teamID; bundleID=policy.bundleID; build=policy.build
        self.codeID=codeID; self.sliceCodeIDs=sliceCodeIDs; self.device=device; self.inode=inode
    }
    #if DEBUG
    /// Verified by nobody: for tests that launch a throwaway app.
    static func unverifiedFixture(policy:ApplicationBundlePolicy)->Self {Self(policy:policy,codeID:"",sliceCodeIDs:[:],device:1,inode:1)}
    #endif
}

public enum ApplicationBundleVerifier {
    private static func directory(_ url:URL) throws -> stat {
        var s=stat()
        guard url.isFileURL,lstat(url.path,&s)==0,s.st_mode & S_IFMT==S_IFDIR else { throw UpdateError.invalidManifest }
        return s
    }
    /// Other programs next to the main one. The app's own signature seals each
    /// of them; here they must also be real Mac code from the same team.
    private static func verifyCompanions(in macos:URL,policy:ApplicationBundlePolicy) throws {
        let names=try FileManager.default.contentsOfDirectory(atPath:macos.path)
        guard names.contains(policy.executable),names.count<=64 else { throw UpdateError.invalidManifest }
        for name in names where name != policy.executable {
            let file=macos.appendingPathComponent(name)
            let processors=try ProgramFile.processors(of:file,kinds:[.program,.library,.plugin])
            for info in try SignedSlices.information(of:file,processors:processors).values {
                guard (info[kSecCodeInfoTeamIdentifier as String] as? String)?.utf8.elementsEqual(policy.teamID.utf8)==true,
                      let flags=(info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
                      flags & SecCodeSignatureFlags.runtime.rawValue != 0 else { throw UpdateError.invalidSignature }
            }
        }
    }

    public static func verify(at input:URL,policy:ApplicationBundlePolicy) throws -> VerifiedApplicationBundle {
        let url=input.standardizedFileURL
        guard url.pathExtension=="app",url.path.utf8.elementsEqual(url.resolvingSymlinksInPath().standardizedFileURL.path.utf8) else {
            throw UpdateError.invalidManifest
        }
        let before=try directory(url)
        let contents=url.appendingPathComponent("Contents"), macos=contents.appendingPathComponent("MacOS")
        _=try directory(contents); _=try directory(macos)
        let exec=macos.appendingPathComponent(policy.executable)
        let processors=try ProgramFile.runnableProcessors(of:exec)
        var requirement:SecRequirement?, staticCode:SecStaticCode?
        let flags=SecCSFlags(rawValue:kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate |
                             kSecCSRestrictSymlinks | kSecCSRestrictSidebandData)
        guard SecRequirementCreateWithString(policy.requirement as CFString,[],&requirement)==errSecSuccess,let requirement,
              SecStaticCodeCreateWithPath(url as CFURL,[],&staticCode)==errSecSuccess,let staticCode,
              SecStaticCodeCheckValidity(staticCode,flags,requirement)==errSecSuccess else { throw UpdateError.invalidSignature }
        try verifyCompanions(in:macos,policy:policy)
        // Every half of a universal app is held to the same policy, also the
        // half this Mac does not run: it is signed separately and can differ.
        var codeIDs:[Processor:String]=[:]
        for (processor,info) in try SignedSlices.information(of:url,processors:processors) {
            codeIDs[processor]=try verifySigning(info,exec:exec,policy:policy)
        }
        guard let running=Processor.running,let codeID=codeIDs[running] else { throw UpdateError.unsupportedBuild }
        let after=try directory(url)
        guard before.st_dev==after.st_dev,before.st_ino==after.st_ino,before.st_dev>0,before.st_ino>0 else { throw UpdateError.invalidManifest }
        return VerifiedApplicationBundle(policy:policy,codeID:codeID,sliceCodeIDs:codeIDs,
                                         device:UInt64(before.st_dev),inode:UInt64(before.st_ino))
    }

    /// Returns the code hash when this half matches the policy exactly.
    private static func verifySigning(_ info:[String:Any],exec:URL,policy:ApplicationBundlePolicy) throws -> String {
        guard (info[kSecCodeInfoTeamIdentifier as String] as? String)?.utf8.elementsEqual(policy.teamID.utf8)==true,
              (info[kSecCodeInfoIdentifier as String] as? String)?.utf8.elementsEqual(policy.bundleID.utf8)==true,
              let signingFlags=(info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
              signingFlags & SecCodeSignatureFlags.runtime.rawValue != 0,
              info[kSecCodeInfoTimestamp as String] is Date,
              let codeID=SignedSlices.codeID(info),
              let plist=info[kSecCodeInfoPList as String] as? [String:Any],
              (plist["CFBundleIdentifier"] as? String)?.utf8.elementsEqual(policy.bundleID.utf8)==true,
              (plist["CFBundleVersion"] as? String)?.utf8.elementsEqual(String(policy.build).utf8)==true,
              (plist["CFBundleShortVersionString"] as? String)?.utf8.elementsEqual(policy.version.utf8)==true,
              (plist["CFBundleExecutable"] as? String)?.utf8.elementsEqual(policy.executable.utf8)==true,
              plist["CFBundlePackageType"] as? String=="APPL",
              let signedMain=info[kSecCodeInfoMainExecutable as String] as? URL,
              signedMain.standardizedFileURL.path.utf8.elementsEqual(exec.standardizedFileURL.path.utf8)
              else { throw UpdateError.invalidSignature }
        let observed:[String:Any]
        if let raw=info[kSecCodeInfoEntitlementsDict as String] {
            guard let dict=raw as? [String:Any] else { throw UpdateError.invalidSignature }
            observed=dict
        } else {
            if let raw=info[kSecCodeInfoEntitlements as String] {
                guard let data=raw as? Data,data.isEmpty else { throw UpdateError.invalidSignature }
            }
            observed=[:]
        }
        guard try BundleEntitlementValue.decode(observed)==policy.entitlements else { throw UpdateError.invalidSignature }
        return codeID
    }
}
