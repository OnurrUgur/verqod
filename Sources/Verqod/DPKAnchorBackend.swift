import Foundation
import Security
import CryptoKit
import CoreFoundation

protocol DPKSecItemGateway {
    func copy(_ query: [String: Any]) -> (OSStatus, [String: Any]?)
    func add(_ values: [String: Any]) -> OSStatus
    func update(_ query: [String: Any], _ values: [String: Any]) -> OSStatus
}
private struct NativeDPKSecItemGateway: DPKSecItemGateway {
    func copy(_ query: [String: Any]) -> (OSStatus, [String: Any]?) {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result as? [String: Any])
    }
    func add(_ values: [String: Any]) -> OSStatus { SecItemAdd(values as CFDictionary,nil) }
    func update(_ query: [String: Any], _ values: [String: Any]) -> OSStatus { SecItemUpdate(query as CFDictionary,values as CFDictionary) }
}

/// Dedicated helper-only Data Protection Keychain CAS. Product and root are
/// compiled configuration, and service/account/access group are derived from
/// the helper identifier, never arbitrary network or IPC parameters.
/// No delete, synchronizable item, user vault group, or fallback store.
final class DPKAnchorBackend: AnchorBackend {
    private let gateway:DPKSecItemGateway
    private let group:String
    private let service:String
    private let account="anchor-v1"
    private let product:String
    private let rootID:String
    private init(teamID:String,helperIdentifier:String,product:String,rootID:String,gateway:DPKSecItemGateway)throws {
        _=try OfficialIdentity(teamID:teamID,bundleID:helperIdentifier)
        guard helperIdentifier != product,isSafeProduct(product),isHexDigest(rootID)
            else{throw UpdateError.invalidConfiguration}
        self.group=teamID+"."+helperIdentifier
        self.service=helperIdentifier+".verqod.checkpoint"
        self.product=product;self.rootID=rootID;self.gateway=gateway
    }
    #if DEBUG
    static func fixture(teamID:String,helperIdentifier:String,product:String,rootID:String,gateway:DPKSecItemGateway)throws->DPKAnchorBackend {
        try DPKAnchorBackend(teamID:teamID,helperIdentifier:helperIdentifier,product:product,rootID:rootID,gateway:gateway)
    }
    #endif
    /// Verify actual official hardened helper and exact distinct DPK group.
    /// Do not call from the host, unsigned builds or an app sharing its vault.
    static func native(teamID:String,helperIdentifier:String,product:String,rootPublicKey:Data)throws->DPKAnchorBackend {
        guard rootPublicKey.count==32,helperIdentifier != product else{throw UpdateError.invalidConfiguration}
        let id=try OfficialIdentity(teamID:teamID,bundleID:helperIdentifier)
        var code:SecCode?,staticCode:SecStaticCode?,req:SecRequirement?,info:CFDictionary?
        guard SecCodeCopySelf([],&code)==errSecSuccess,let code,
              SecRequirementCreateWithString(id.requirement as CFString,[],&req)==errSecSuccess,let req,
              SecCodeCheckValidity(code,[],req)==errSecSuccess,
              SecCodeCopyStaticCode(code,[],&staticCode)==errSecSuccess,let staticCode,
              SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
              let dict=info as? [String:Any],let flags=(dict[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
              flags&SecCodeSignatureFlags.runtime.rawValue != 0,
              let task=SecTaskCreateFromSelf(nil) else{throw UpdateError.unsupportedBuild}
        let expected=teamID+"."+helperIdentifier
        let actualID=SecTaskCopyValueForEntitlement(task,"com.apple.application-identifier" as CFString,nil) as? String
        let groups=SecTaskCopyValueForEntitlement(task,"keychain-access-groups" as CFString,nil) as? [String]
        let debug=SecTaskCopyValueForEntitlement(task,"com.apple.security.get-task-allow" as CFString,nil) as? Bool
        let forbidden=["get-task-allow","com.apple.security.cs.disable-library-validation","com.apple.security.cs.allow-unsigned-executable-memory",
                       "com.apple.security.cs.disable-executable-page-protection","com.apple.security.cs.allow-jit","com.apple.security.cs.allow-dyld-environment-variables"]
        guard actualID?.utf8.elementsEqual(expected.utf8)==true,groups==[expected],debug != true,
              forbidden.allSatisfy({SecTaskCopyValueForEntitlement(task,$0 as CFString,nil)==nil})
            else{throw UpdateError.unsupportedBuild}
        return try DPKAnchorBackend(teamID:teamID,helperIdentifier:helperIdentifier,product:product,
                                    rootID:sha256Hex(rootPublicKey),gateway:NativeDPKSecItemGateway())
    }
    private func validated(_ data:Data)throws->ProtectedAnchorSnapshot {
        let value=try ProtectedAnchorSnapshot.load(data)
        guard value.product==product,value.rootID==rootID else{throw UpdateError.checkpointUnavailable}
        return value
    }
    private var scope: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrAccessGroup as String: group,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }
    func read() throws -> Data? {
        var q = scope
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        q[kSecReturnData as String] = true
        q[kSecReturnAttributes as String] = true
        let (status, values) = gateway.copy(q)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let values,
              (values[kSecAttrService as String] as? String)?.utf8.elementsEqual(service.utf8) == true,
              (values[kSecAttrAccount as String] as? String)?.utf8.elementsEqual(account.utf8) == true,
              (values[kSecAttrAccessGroup as String] as? String)?.utf8.elementsEqual(group.utf8) == true,
              values[kSecAttrSynchronizable as String] as? Bool == false,
              values[kSecAttrAccessible as String] as? String == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String,
              let data = values[kSecValueData as String] as? Data,
              let hash = values[kSecAttrGeneric as String] as? Data, hash == Data(SHA256.hash(data: data)) else { throw UpdateError.checkpointUnavailable }
        _ = try validated(data)
        return data
    }
    func replace(expected: Data?, with value: Data) throws {
        let next = try validated(value)
        guard try read() == expected else { throw UpdateError.checkpointUnavailable }
        let digest = Data(SHA256.hash(data: value))
        let status: OSStatus
        if let expected {
            let old = try validated(expected)
            guard old.permitsReplacement(next) else { throw UpdateError.replayedManifest }
            var selector = scope
            selector[kSecAttrGeneric as String] = Data(SHA256.hash(data: expected))
            status = gateway.update(selector,[kSecValueData as String:value,kSecAttrGeneric as String:digest])
        } else {
            var attributes = scope
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            attributes[kSecValueData as String] = value
            attributes[kSecAttrGeneric as String] = digest
            status = gateway.add(attributes)
        }
        guard status == errSecSuccess, try read() == value else { throw UpdateError.checkpointUnavailable }
    }
}
