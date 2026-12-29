import Foundation
import Security

/// Internal spike helper. Code identity alone is NOT notarization, path safety, runtime entitlement validation, or permission to install.
struct OfficialIdentity {
    let requirement: String
    init(teamID: String, bundleID: String) throws {
        guard teamID.utf8.count == 10, teamID.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
              bundleID.utf8.count <= 255, !bundleID.isEmpty,
              bundleID.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 46 }),
              bundleID.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ !$0.isEmpty }) else { throw UpdateError.invalidConfiguration }
        // Apple Developer ID Application certificate markers; no Xcode Development or ad hoc signatures.
        requirement = "anchor apple generic and identifier \"\(bundleID)\" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"\(teamID)\""
    }
}

enum BundleSignatureProbe {
    private static func compile(_ requirement: String) -> SecRequirement? {
        var result: SecRequirement?
        let status = SecRequirementCreateWithString(requirement as CFString, SecCSFlags(rawValue: 0), &result)
        return status == errSecSuccess ? result : nil
    }
    static func compilesRequirement(_ requirement: String) -> Bool { compile(requirement) != nil }

    /// Only use for proof on inert synthetic bundles. Does not eliminate TOCTOU and does not check notarization.
    static func checkStrictIntegrity(at url: URL, requirement: String) -> Bool {
        var freshURL = url
        freshURL.removeAllCachedResourceValues()
        guard freshURL.isFileURL, let values = try? freshURL.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
              values.isDirectory == true, values.isSymbolicLink == false, let expected = compile(requirement) else { return false }
        var staticCode: SecStaticCode?
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        guard SecStaticCodeCreateWithPath(freshURL as CFURL, SecCSFlags(rawValue: 0), &staticCode) == errSecSuccess,
              let code = staticCode else { return false }
        return SecStaticCodeCheckValidity(code, flags, expected) == errSecSuccess
    }
}
