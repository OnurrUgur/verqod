import Foundation
import Security
import Darwin

/// One answer from `verqod doctor`.
package struct DiagnosticFinding: Codable, Equatable, Sendable {
    package enum Status: String, Codable, Sendable {
        case pass, fail, warning, notChecked = "not_checked"
    }
    /// Stable identifier. Scripts may rely on it.
    package let id: String
    package let status: Status
    package let message: String
    /// What to do about it. Nil when nothing is needed.
    package let fix: String?
}

package struct DiagnosticReport: Codable, Equatable, Sendable {
    package let schema: Int
    package let app: String
    package let findings: [DiagnosticFinding]
    package var hasFailure: Bool { findings.contains { $0.status == .fail } }
}

/// Read-only, offline explanation of why the update engine would refuse an app.
///
/// This is a developer tool, never an authorization. The engine does not call
/// it, and a clean report does not permit an installation. It opens no network
/// connection, starts no program, reads no private key and changes nothing.
/// The individual checks only explain; `engine` runs the engine's own verifier,
/// so a rule missing here can't turn into a false pass.
package enum IntegrationDiagnostics {
    /// `ownLoader`: the app has its own helper program and reads its configuration itself.
    package static func inspect(app input: URL, ownLoader: Bool = false, now: Date = Date()) -> DiagnosticReport {
        var run = Run(app: input.standardizedFileURL, ownLoader: ownLoader, now: now)
        run.inspect()
        return DiagnosticReport(schema: 1, app: run.app.lastPathComponent, findings: run.findings)
    }

    /// The keys that both Info.plist files seal, and their types.
    enum ConfigurationKeys {
        static let text = ["TeamID", "HostBundleIdentifier", "HostExecutable", "HostVersion", "HelperIdentifier",
                           "RootPublicKey", "ReleaseBase", "AssetPrefix", "MetadataOrigin", "AuthorizationURL", "ManifestURL"]
        static let integer = ["HostBuild", "MinimumEpoch", "MinimumSequence", "MinimumLaunchableBuild"]
    }

    static func missingKeys(_ values: [String: Any]) -> [String] {
        var missing = ConfigurationKeys.text.filter { (values[$0] as? String)?.isEmpty != false }
        missing += ConfigurationKeys.integer.filter { (values[$0] as? UInt64 ?? 0) == 0 }
        if !(values["HostEntitlements"] is [String: Any]) { missing.append("HostEntitlements") }
        if !(values["AssetRedirectHosts"] is [String]) { missing.append("AssetRedirectHosts") }
        return missing
    }

    static func entitlements(_ values: [String: Any]) -> [String: BundleEntitlementValue]? {
        var result: [String: BundleEntitlementValue] = [:]
        for (key, value) in values {
            if let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() { result[key] = .flag(number.boolValue) }
            else if let text = value as? String { result[key] = .text(text) }
            else if let texts = value as? [String] { result[key] = .texts(texts) }
            else { return nil }
        }
        return result
    }

    /// Reasons the update archive could not carry this file or folder name.
    static func archiveProblem(path: String) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        if path.utf8.count > 512 || parts.count > AARFixtureReader.maximumDepth { return "the path is too long or too deep" }
        for part in parts where !AARFixtureReader.validComponent(part) {
            return "the name is too long, ends with a dot or space, or has a slash, colon, backslash, percent sign or invisible character"
        }
        return nil
    }

}

private struct SignedCode {
    let values: [String: Any]
    let isValid: Bool
    var plist: [String: Any]? { values[kSecCodeInfoPList as String] as? [String: Any] }
    var team: String? { values[kSecCodeInfoTeamIdentifier as String] as? String }
    var hasHardenedRuntime: Bool {
        ((values[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0) & SecCodeSignatureFlags.runtime.rawValue != 0
    }
    var hasTimestamp: Bool { values[kSecCodeInfoTimestamp as String] is Date }
    var entitlements: [String: Any] { values[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:] }

    init?(_ url: URL) {
        var code: SecStaticCode?, info: CFDictionary?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate |
                               kSecCSRestrictSymlinks | kSecCSRestrictSidebandData | 1 << 29) // kSecCSNoNetworkAccess
        isValid = SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let values = info as? [String: Any], values[kSecCodeInfoIdentifier as String] != nil else { return nil }
        self.values = values
    }
}

private struct Run {
    let app: URL, ownLoader: Bool, now: Date
    var findings: [DiagnosticFinding] = []

    init(app: URL, ownLoader: Bool, now: Date) { self.app = app; self.ownLoader = ownLoader; self.now = now }

    mutating func add(_ id: String, _ status: DiagnosticFinding.Status, _ message: String, fix: String? = nil) {
        findings.append(DiagnosticFinding(id: id, status: status, message: message, fix: fix))
    }

    mutating func inspect() {
        var node = stat()
        guard app.pathExtension == "app", lstat(app.path, &node) == 0, node.st_mode & S_IFMT == S_IFDIR,
              let plist = readPlist(app.appendingPathComponent("Contents/Info.plist")),
              let bundleID = plist["CFBundleIdentifier"] as? String, let executable = plist["CFBundleExecutable"] as? String else {
            add("app.bundle", .fail, "This is not a macOS app bundle with a readable Info.plist.",
                fix: "Pass the path of the built .app folder itself, not a link to it.")
            return
        }
        add("app.bundle", .pass, "\(bundleID) is a macOS app bundle.")
        let build = checkVersion(plist)
        checkExecutable(executable)
        checkContents()
        let signed = checkSignature(expectedID: bundleID)
        let config = checkConfiguration(signed?.plist ?? plist, bundleID: bundleID, executable: executable, build: build, signed: signed)
        checkHelper(config: config, hostPlist: signed?.plist ?? plist)
        checkLoader(config: config, hostPlist: signed?.plist ?? plist)
        checkEngine(config)
        add("app.notarization", .notChecked, "Notarization is not checked here, because that can contact Apple.",
            fix: "Run: xcrun stapler validate \"\(app.lastPathComponent)\" and spctl --assess --type execute -v \"\(app.lastPathComponent)\"")
        add("feed.live", .notChecked, "The update addresses were not contacted.", fix: nil)
        add("app.health", .notChecked, "Only your app can prove that a new version started correctly.", fix: nil)
    }

    private func readPlist(_ url: URL) -> [String: Any]? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
    }

    private mutating func checkVersion(_ plist: [String: Any]) -> UInt64? {
        let version = plist["CFBundleShortVersionString"] as? String ?? "", text = plist["CFBundleVersion"] as? String ?? ""
        let build = UInt64(text).flatMap { $0 > 0 && String($0) == text ? $0 : nil }
        if (try? StableVersion(version)) == nil {
            add("app.version", .fail, "CFBundleShortVersionString is \"\(version)\".", fix: "Use exactly three numbers, such as 1.4.0.")
        } else if build == nil {
            add("app.version", .fail, "CFBundleVersion is \"\(text)\".", fix: "Use one whole number that grows with every release, such as 42.")
        } else {
            add("app.version", .pass, "Version \(version), build \(text).")
        }
        return build
    }

    private mutating func checkExecutable(_ name: String) {
        let folder = app.appendingPathComponent("Contents/MacOS")
        let files = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        let foreign = files.sorted().filter {
            $0 != name && (try? ProgramFile.processors(of: folder.appendingPathComponent($0), kinds: [.program, .library, .plugin])) == nil
        }
        if !files.contains(name) {
            add("app.executable", .fail, "Contents/MacOS does not hold the main program, \(name).")
        } else if !foreign.isEmpty {
            add("app.executable", .fail, "Contents/MacOS holds items that are not 64-bit Mac programs: \(foreign.joined(separator: ", ")).",
                fix: "Move scripts and data to Contents/Resources.")
        } else {
            add("app.executable", .pass, files.count == 1 ? "Contents/MacOS holds only \(name)." : "Contents/MacOS holds \(name) and \(files.count - 1) more.")
        }
        guard let processors = try? ProgramFile.processors(of: folder.appendingPathComponent(name)) else {
            add("app.architecture", .fail, "The main program is not a 64-bit Mac program for Apple silicon, Intel or both.")
            return
        }
        let built = processors.map(\.rawValue).sorted().joined(separator: " and ")
        if let running = Processor.running, !processors.contains(running) {
            add("app.architecture", .warning, "Built for \(built), but this Mac runs \(running.rawValue). The final engine check can't pass here.",
                fix: "Run doctor on a Mac with the same processor type.")
        } else {
            add("app.architecture", .pass, "Built for \(built).")
        }
    }

    /// The same names, kinds and sizes the archive reader accepts.
    private mutating func checkContents() {
        let limits = ArchiveLimits.production
        var problems: [String] = [], problemCount = 0, modes = 0, entries = 1, total = 0
        func note(_ text: String) { problemCount += 1; if problems.count < 5 { problems.append(text) } }
        if let reason = IntegrationDiagnostics.archiveProblem(path: app.lastPathComponent) { note("\(app.lastPathComponent): \(reason)") }
        var unreadable = false
        let walker = FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil, options: [],
                                                    errorHandler: { _, _ in unreadable = true; return true })
        let prefix = app.path.utf8.count + 1
        while let url = walker?.nextObject() as? URL {
            entries += 1
            let path = String(decoding: Array(url.path.utf8.dropFirst(prefix)), as: UTF8.self)
            var node = stat()
            guard lstat(url.path, &node) == 0 else { unreadable = true; continue }
            let mode = node.st_mode & 0o7777
            switch node.st_mode & S_IFMT {
            case S_IFLNK:
                let target = (try? FileManager.default.destinationOfSymbolicLink(atPath: url.path)) ?? ""
                if !AARFixtureReader.validLink((app.lastPathComponent + "/" + path).split(separator: "/").map(String.init), target: target) {
                    note("\(path): link to \(target)")
                } else if !FileManager.default.fileExists(atPath: url.path) { note("\(path): link to nothing") }
            case S_IFDIR: if mode != 0o755 { modes += 1 }
            case S_IFREG:
                if mode != 0o644 && mode != 0o755 { modes += 1 }
                total += Int(node.st_size)
            default: note("\(path): not a regular file or folder")
            }
            if let reason = IntegrationDiagnostics.archiveProblem(path: app.lastPathComponent + "/" + path) { note("\(path): \(reason)") }
        }
        if unreadable {
            add("app.contents", .fail, "Some files in the app could not be read.")
        } else if problemCount > 0 {
            let more = problemCount > problems.count ? " And \(problemCount - problems.count) more." : ""
            add("app.contents", .fail, "The update archive can't carry these items. " + problems.joined(separator: "; ") + "." + more,
                fix: "Rename or remove them. Links are allowed only inside a framework, to something in the folder that holds the link or below it.")
        } else {
            add("app.contents", .pass, "Every file name and kind fits the update archive.")
        }
        if modes > 0 {
            add("app.modes", .warning, "\(modes) item\(modes == 1 ? " has" : "s have") unusual permissions.",
                fix: "Your archive tool must store folders and programs as 755 and other files as 644. Verqod refuses other modes.")
        }
        let size = "\(entries) items, \(total / 1_048_576) MiB"
        if entries > limits.maximumEntries || total > limits.maximumTotalBytes {
            add("app.size", .fail, "The app is too large for an automatic update: \(size).",
                fix: "The limits are \(limits.maximumEntries) items and \(limits.maximumTotalBytes / 1_048_576) MiB.")
        } else {
            add("app.size", .pass, "\(size), within the limits.")
        }
    }

    private mutating func checkSignature(expectedID: String) -> SignedCode? {
        guard let code = SignedCode(app) else {
            add("app.signature", .fail, "The app is not signed.", fix: "Sign it with a Developer ID Application certificate.")
            return nil
        }
        reportSignature("app.signature", code, name: "app")
        return code
    }

    private mutating func reportSignature(_ id: String, _ code: SignedCode, name: String) {
        if !code.isValid {
            add(id, .fail, "The \(name)'s signature is not valid. It may have changed after signing.", fix: "Sign it again, inner code first.")
        } else if code.team == nil {
            add(id, .fail, "The \(name) has only a local signature without a team.", fix: "Sign it with a Developer ID Application certificate.")
        } else if !code.hasHardenedRuntime {
            add(id, .fail, "The \(name) is signed without the hardened runtime.", fix: "Sign with codesign --options runtime.")
        } else if !code.hasTimestamp {
            add(id, .fail, "The \(name)'s signature has no secure timestamp.", fix: "Sign with codesign --timestamp.")
        } else {
            add(id, .pass, "The \(name) is signed by team \(code.team ?? "") with the hardened runtime and a timestamp.")
        }
    }

    private mutating func checkConfiguration(_ plist: [String: Any], bundleID: String, executable: String, build: UInt64?,
                                             signed: SignedCode?) -> [String: Any]? {
        guard let config = plist["VerqodConfiguration"] as? [String: Any] else {
            add("config.present", .fail, "The app's Info.plist has no VerqodConfiguration dictionary.",
                fix: "Add it to the app and its helper before signing. docs/INTEGRATION.md lists the keys.")
            return nil
        }
        let missing = IntegrationDiagnostics.missingKeys(config)
        guard missing.isEmpty else {
            add("config.present", .fail, "VerqodConfiguration has missing, empty or wrongly typed keys: \(missing.joined(separator: ", ")).",
                fix: "docs/INTEGRATION.md lists every key and its type.")
            return nil
        }
        add("config.present", .pass, "VerqodConfiguration has every key.")
        func text(_ key: String) -> String { config[key] as? String ?? "" }
        func number(_ key: String) -> UInt64 { config[key] as? UInt64 ?? 0 }

        var wrong: [String] = []
        if text("HostBundleIdentifier") != bundleID { wrong.append("HostBundleIdentifier") }
        if text("HostExecutable") != executable { wrong.append("HostExecutable") }
        if text("HostVersion") != plist["CFBundleShortVersionString"] as? String { wrong.append("HostVersion") }
        if number("HostBuild") != build { wrong.append("HostBuild") }
        if let team = signed?.team, text("TeamID") != team { wrong.append("TeamID") }
        if let signed, let declared = config["HostEntitlements"] as? [String: Any],
           !NSDictionary(dictionary: declared).isEqual(to: signed.entitlements) { wrong.append("HostEntitlements") }
        if wrong.isEmpty {
            add("config.matches", .pass, "VerqodConfiguration describes this app.")
        } else {
            add("config.matches", .fail, "These keys don't match the app itself: \(wrong.joined(separator: ", ")).",
                fix: "Write them from the values the app is built and signed with.")
        }

        if let root = Data(base64Encoded: text("RootPublicKey")),
           (try? RootKeyAuthority(product: bundleID, rootPublicKey: root, minimumEpoch: 1, minimumSequence: 1)) != nil {
            add("config.root_key", .pass, "The root public key is readable.")
        } else {
            add("config.root_key", .fail, "RootPublicKey is not a usable key.", fix: "Use the Base64 text of the 32-byte Ed25519 public key.")
        }

        if number("MinimumLaunchableBuild") > number("HostBuild") {
            add("config.floors", .fail, "MinimumLaunchableBuild is higher than this app's own build.", fix: "Set it to this build or lower.")
        } else {
            add("config.floors", .pass, "MinimumLaunchableBuild allows this build.")
        }
        checkAddresses(origin: text("MetadataOrigin"), authorization: text("AuthorizationURL"), manifest: text("ManifestURL"),
                       base: text("ReleaseBase"), redirects: config["AssetRedirectHosts"] as? [String] ?? [])
        return config
    }

    private mutating func checkAddresses(origin: String, authorization: String, manifest: String, base: String, redirects: [String]) {
        func usable(_ url: String) -> Bool {
            (try? DownloadSpec(endpoint: url, maximumBytes: 1, expectedBytes: nil, redirectHosts: [])) != nil
        }
        let originHost = URLComponents(string: origin)?.host ?? ""
        let releaseHost = URLComponents(string: base)?.host ?? ""
        var problems: [String] = []
        if origin != "https://" + originHost || !isCanonicalDNSHost(originHost) { problems.append("MetadataOrigin must be only https:// and a host name") }
        for (name, url) in [("AuthorizationURL", authorization), ("ManifestURL", manifest)] {
            if !usable(url) { problems.append("\(name) is not a plain https address") }
            else if URLComponents(string: url)?.host != originHost { problems.append("\(name) is not on MetadataOrigin") }
        }
        if authorization == manifest { problems.append("AuthorizationURL and ManifestURL are the same") }
        if !usable(base) || !base.hasSuffix("/") { problems.append("ReleaseBase must be a plain https address that ends with /") }
        if !releaseHost.isEmpty, releaseHost == originHost { problems.append("the signed metadata and the app archive are on the same host") }
        if redirects.count > 8 || !redirects.allSatisfy(isCanonicalDNSHost) { problems.append("AssetRedirectHosts holds something other than host names") }
        if problems.isEmpty {
            add("config.addresses", .pass, "Metadata comes from \(originHost), archives from \(releaseHost).")
        } else {
            add("config.addresses", .fail, "The update addresses can't be used: \(problems.joined(separator: "; ")).",
                fix: "Host the two signed metadata files on one https host and the archives on another.")
        }
    }

    private func helpers(_ identifier: String?) -> [URL] {
        let folder = app.appendingPathComponent("Contents/Helpers")
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []).filter { $0.hasSuffix(".app") }.sorted()
        return names.map { folder.appendingPathComponent($0) }.filter {
            identifier == nil || readPlist($0.appendingPathComponent("Contents/Info.plist"))?["CFBundleIdentifier"] as? String == identifier
        }
    }

    private mutating func checkHelper(config: [String: Any]?, hostPlist: [String: Any]) {
        let identifier = config?["HelperIdentifier"] as? String
        let found = helpers(identifier)
        guard found.count == 1, let helper = found.first else {
            add("helper.present", .fail, found.isEmpty ? "Contents/Helpers has no helper app\(identifier.map { " with the identifier \($0)" } ?? "")."
                                                       : "Contents/Helpers has more than one matching helper app.",
                fix: "Embed one separately signed helper app in Contents/Helpers.")
            return
        }
        add("helper.present", .pass, "Found \(helper.lastPathComponent).")
        guard let code = SignedCode(helper) else {
            add("helper.signature", .fail, "The helper is not signed.", fix: "Sign it with the same Developer ID certificate as the app, before the app.")
            return
        }
        reportSignature("helper.signature", code, name: "helper")
        func processors(_ bundle: URL, _ plist: [String: Any]?) -> Set<Processor> {
            let program = bundle.appendingPathComponent("Contents/MacOS").appendingPathComponent(plist?["CFBundleExecutable"] as? String ?? "")
            return (try? ProgramFile.processors(of: program)) ?? []
        }
        let built = processors(helper, code.plist)
        if built.isEmpty || built != processors(app, hostPlist) {
            add("helper.architecture", .fail, "The helper is not built for the same processors as the app.",
                fix: "Build both for the same processors. For a universal app: swift build -c release --arch arm64 --arch x86_64")
        }
        let codeIDs = (try? SignedSlices.codeIDs(of: helper, processors: built)) ?? [:]
        if HelperPin.matches(hostPlist[HelperPin.field], codeIDs: codeIDs) {
            add("helper.pin", .pass, "The app is pinned to this exact helper.")
        } else {
            let hashes = codeIDs.map { "\($0) = \($1)" }.sorted()
            let wanted = codeIDs.count > 1 ? "a dictionary with \(hashes.joined(separator: " and "))" : codeIDs.values.first ?? "its CDHash"
            add("helper.pin", .fail, "\(HelperPin.field) in the app's Info.plist does not match the helper.",
                fix: "Sign the helper, write \(wanted) into the app's Info.plist, then sign the app without signing the helper again.")
        }
        if let config {
            let same = (code.plist?["VerqodConfiguration"] as? [String: Any]).map { NSDictionary(dictionary: $0).isEqual(to: config) } ?? false
            add("helper.config", same ? .pass : .fail, same ? "The app and helper hold the same VerqodConfiguration."
                                                            : "The helper's VerqodConfiguration is missing or differs from the app's.",
                fix: same ? nil : "Write the same dictionary into both Info.plist files before signing.")
            let team = config["TeamID"] as? String ?? "", id = identifier ?? ""
            let isolated = NestedHelperIdentity.validHelperEntitlements(code.entitlements, teamID: team, helperIdentifier: id)
            add("helper.entitlements", isolated ? .pass : .fail, isolated ? "The helper has its own keychain group and nothing extra."
                                                                          : "The helper's entitlements are not the ones Verqod requires.",
                fix: isolated ? nil : "Give it only its application identifier, team identifier and one keychain group, all for \(team).\(id).")
            checkProfile(helper.appendingPathComponent("Contents/embedded.provisionprofile"), code: code, team: team, identifier: id)
        }
    }

    private mutating func checkProfile(_ url: URL, code: SignedCode, team: String, identifier: String) {
        guard let profile = ProvisioningProfile(url) else {
            add("helper.profile", .fail, "The helper has no readable embedded.provisionprofile.",
                fix: "Create a Developer ID provisioning profile for \(identifier) and copy it into the helper before signing.")
            return
        }
        let leaf = (code.values[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first.map { SecCertificateCopyData($0) as Data } ?? Data()
        guard NestedHelperIdentity.profileMatches(profile.values, teamID: team, helperIdentifier: identifier, certificate: leaf, now: now) else {
            let expired = (profile.values["ExpirationDate"] as? Date).map { $0 <= now } ?? false
            add("helper.profile", .fail, expired ? "The helper's provisioning profile has expired."
                                                 : "The helper's provisioning profile belongs to another app, team or certificate.",
                fix: "Create a new Developer ID profile for \(identifier) with the certificate you sign with.")
            return
        }
        // The engine compares this date with the clock of the user's Mac. Apple's
        // own signing certificate may end earlier; it is judged as of the day
        // the profile was signed, so it does not matter here.
        guard let end = profile.values["ExpirationDate"] as? Date else { return }
        let day = ISO8601DateFormatter.string(from: end, timeZone: TimeZone(secondsFromGMT: 0)!, formatOptions: [.withFullDate])
        let soon = end.timeIntervalSince(now) < 365 * 86400
        add("helper.profile", soon ? .warning : .pass, "The profile fits. Copies of this version stop updating by themselves after \(day).",
            fix: soon ? "Ship a version with a new profile well before that day." : nil)
    }

    /// The engine accepts apps that VerqodUpdater and the ready-made helper can't
    /// load. Such a release would install and then never update again.
    private mutating func checkLoader(config: [String: Any]?, hostPlist: [String: Any]) {
        guard let config else { return }
        if ownLoader {
            add("loader", .notChecked, "Your own configuration loader and helper program were not checked.")
            return
        }
        let system = OperatingSystemVersion(majorVersion: 14, minorVersion: 0, patchVersion: 0)
        let named = helpers(config["HelperIdentifier"] as? String).first?.lastPathComponent == VerqodConfiguration.stockHelperName
        if !named {
            add("loader", .fail, "The helper app is not named \(VerqodConfiguration.stockHelperName), so VerqodUpdater can't find it.",
                fix: "Rename it, or pass --own-loader if you wrote your own helper program and update flow.")
        } else if (try? VerqodConfiguration.sealed(in: hostPlist, runningOS: system)) == nil {
            add("loader", .fail, "VerqodUpdater and the ready-made helper can't load this configuration.",
                fix: "Check ManualDownloadURL first: it must be a plain https address. Pass --own-loader only if you wrote your own helper program and update flow.")
        } else {
            add("loader", .pass, "VerqodUpdater and the ready-made helper can load the configuration.")
        }
    }

    /// The engine's own verdict, whatever the explanations above say.
    private mutating func checkEngine(_ config: [String: Any]?) {
        guard let config else {
            add("engine", .notChecked, "The engine's own check needs a complete VerqodConfiguration.")
            return
        }
        func text(_ key: String) -> String { config[key] as? String ?? "" }
        do {
            guard let entitlements = IntegrationDiagnostics.entitlements(config["HostEntitlements"] as? [String: Any] ?? [:]),
                  let root = Data(base64Encoded: text("RootPublicKey")), let build = config["HostBuild"] as? UInt64,
                  let helper = helpers(text("HelperIdentifier")).first,
                  let helperExecutable = readPlist(helper.appendingPathComponent("Contents/Info.plist"))?["CFBundleExecutable"] as? String
                else { throw UpdateError.invalidConfiguration }
            let policy = try ApplicationBundlePolicy(teamID: text("TeamID"), bundleID: text("HostBundleIdentifier"), version: text("HostVersion"),
                                                     build: build, executable: text("HostExecutable"), entitlements: entitlements)
            _ = try VerqodConfiguration(hostPolicy: policy, officialBuild: true, rootPublicKey: root,
                minimumEpoch: config["MinimumEpoch"] as? UInt64 ?? 0, minimumSequence: config["MinimumSequence"] as? UInt64 ?? 0,
                minimumLaunchableBuild: config["MinimumLaunchableBuild"] as? UInt64 ?? 0, runningOS: "14.0.0",
                releaseBase: text("ReleaseBase"), assetPrefix: text("AssetPrefix"), maximumAssetBytes: ArchiveLimits.production.maximumTotalBytes,
                authorizationEndpoint: text("AuthorizationURL"), manifestEndpoint: text("ManifestURL"),
                manualReleaseURL: "https://manual.example/", redirectHosts: Set(config["AssetRedirectHosts"] as? [String] ?? []),
                helperName: helper.lastPathComponent, helperExecutable: helperExecutable, helperIdentifier: text("HelperIdentifier"),
                metadataOrigin: text("MetadataOrigin"))
            _ = try NestedHelperIdentity.verify(inHost: app, policy: policy, helperName: helper.lastPathComponent,
                                                helperExecutable: helperExecutable, helperIdentifier: text("HelperIdentifier"),
                                                requireSealedConfiguration: true)
            add("engine", .pass, "Verqod's own verifier accepts the app and its helper.")
        } catch {
            let explained = findings.contains { $0.status == .fail || ($0.id == "app.architecture" && $0.status == .warning) }
            add("engine", .fail, "Verqod's own verifier refuses this app (\(error)).",
                fix: explained ? "Fix the problems above first." : "No check above explains this. Please report it as a Verqod issue.")
        }
    }
}

/// Reads the profile only to explain it. The engine authenticates it separately.
private struct ProvisioningProfile {
    let values: [String: Any]

    init?(_ url: URL) {
        var decoder: CMSDecoder?, content: CFData?
        guard let size = try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int, (1...1_048_576).contains(size),
              let data = try? Data(contentsOf: url), CMSDecoderCreate(&decoder) == errSecSuccess, let decoder,
              data.withUnsafeBytes({ CMSDecoderUpdateMessage(decoder, $0.baseAddress!, $0.count) }) == errSecSuccess,
              CMSDecoderFinalizeMessage(decoder) == errSecSuccess,
              CMSDecoderCopyContent(decoder, &content) == errSecSuccess, let content,
              let values = try? PropertyListSerialization.propertyList(from: content as Data, options: [], format: nil) as? [String: Any]
            else { return nil }
        self.values = values
    }
}
