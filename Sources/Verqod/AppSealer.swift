import Foundation
import Security
import Darwin

/// The choices a developer makes once. Everything else is read from the app.
/// Kept as `verqod.json` next to the app's source; it holds nothing secret.
package struct SealingPlan: Codable, Equatable, Sendable {
    package var teamID: String
    package var helperIdentifier: String
    package var rootPublicKey: String
    /// Folder address of `authorization.json` and `manifest.json`.
    package var metadataBase: String
    /// Folder address of the archives, such as `https://github.com/me/app/releases/download/`.
    package var releaseBase: String
    package var assetPrefix: String
    package var manualDownloadURL: String
    package var minimumEpoch: UInt64 = 1
    package var minimumSequence: UInt64 = 1
    package var minimumLaunchableBuild: UInt64 = 1

    package init(teamID: String, bundleID: String, rootPublicKey: String, metadataBase: String, releaseBase: String, assetPrefix: String, manualDownloadURL: String) {
        self.teamID = teamID; helperIdentifier = bundleID + ".verqod-helper"; self.rootPublicKey = rootPublicKey
        self.metadataBase = metadataBase; self.releaseBase = releaseBase; self.assetPrefix = assetPrefix; self.manualDownloadURL = manualDownloadURL
    }

    package static func read(_ file: URL) throws -> SealingPlan {
        guard let data = try? Data(contentsOf: file), let plan = try? JSONDecoder().decode(SealingPlan.self, from: data)
            else { throw SealingError.refused("\(file.lastPathComponent) is missing, or is not a complete Verqod plan.") }
        return plan
    }
    package func write(to file: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        do { try UpdatePackager.write(encoder.encode(self) + Data("\n".utf8), to: file) }
        catch PackagingError.outputExists(let name) { throw SealingError.refused("\(name) already exists and was not changed.") }
    }

    /// The dictionary both Info.plist files get, checked by the loader the app will use.
    func configuration(for app: [String: Any], entitlements: [String: Any]) throws -> [String: Any] {
        guard let bundleID = app["CFBundleIdentifier"] as? String, let version = app["CFBundleShortVersionString"] as? String,
              let build = (app["CFBundleVersion"] as? String).flatMap(UInt64.init), let executable = app["CFBundleExecutable"] as? String
            else { throw SealingError.refused("The app's Info.plist needs an identifier, a program name, a version such as 1.4.0 and a whole-number build.") }
        let github = URLComponents(string: releaseBase)?.host == "github.com"
        let values: [String: Any] = [
            "TeamID": teamID, "HostBundleIdentifier": bundleID, "HostExecutable": executable, "HostVersion": version, "HostBuild": build,
            "HostEntitlements": entitlements, "HelperIdentifier": helperIdentifier, "RootPublicKey": rootPublicKey,
            "MinimumEpoch": minimumEpoch, "MinimumSequence": minimumSequence, "MinimumLaunchableBuild": minimumLaunchableBuild,
            "ReleaseBase": releaseBase, "AssetPrefix": assetPrefix, "ManualDownloadURL": manualDownloadURL,
            "MetadataOrigin": URLComponents(string: metadataBase)?.host.map { "https://" + $0 } ?? "",
            "AuthorizationURL": metadataBase + "authorization.json", "ManifestURL": metadataBase + "manifest.json",
            "AssetRedirectHosts": github ? ["release-assets.githubusercontent.com"] : [String]()]
        var trial = app
        trial["VerqodConfiguration"] = values
        guard metadataBase.hasSuffix("/"), releaseBase.hasSuffix("/")
            else { throw SealingError.refused("metadataBase and releaseBase must end with /.") }
        guard let data = try? PropertyListSerialization.data(fromPropertyList: trial, format: .xml, options: 0),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              (try? VerqodConfiguration.sealed(in: plist, runningOS: OperatingSystemVersion(majorVersion: 14, minorVersion: 0, patchVersion: 0))) != nil
            else { throw SealingError.refused("The app or the plan has a value that Verqod can't use. Compare them with docs/INTEGRATION.md: https addresses on two different hosts, a three-number version, and no debugging entitlements.") }
        return values
    }
}

package enum SealingError: Error, Equatable, CustomStringConvertible {
    case refused(String), tool(String), doctorFoundProblems(DiagnosticReport)
    package var description: String {
        switch self {
        case .refused(let reason): return reason
        case .tool(let output): return "codesign failed: \(output)"
        case .doctorFoundProblems: return "The app was signed, but doctor still finds problems. Don't publish it."
        }
    }
}

/// Puts the helper and the sealed configuration into a built app and signs both.
///
/// `codesign` uses the certificate in the Keychain; Verqod never sees its key.
/// The work happens on a copy, so a failure leaves the input as it was.
package enum AppSealer {
    package struct Signing: Sendable {
        let identity: String, keychain: String?, helperProfile: URL, entitlements: URL?
        package init(identity: String, keychain: String?, helperProfile: URL, entitlements: URL?) {
            self.identity = identity; self.keychain = keychain; self.helperProfile = helperProfile; self.entitlements = entitlements
        }
    }

    package static func seal(app input: URL, plan: SealingPlan, helper: URL, signing: Signing, output: URL) throws -> DiagnosticReport {
        let input = input.standardizedFileURL, output = output.standardizedFileURL
        guard output.pathExtension == "app", output.lastPathComponent == input.lastPathComponent
            else { throw SealingError.refused("The output must have the same name as the app, in another folder.") }
        guard !FileManager.default.fileExists(atPath: output.path) else { throw SealingError.refused("\(output.lastPathComponent) already exists in the output folder and was not changed.") }
        let work = output.deletingLastPathComponent().appendingPathComponent(".verqod-seal-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: work) }
        let app = work.appendingPathComponent(input.lastPathComponent)
        try FileManager.default.copyItem(at: input, to: app)

        let entitlements = try hostEntitlements(input, file: signing.entitlements)
        let nested = try assemble(app: app, plan: plan, helper: helper, profile: signing.helperProfile, entitlements: entitlements)
        try normalizeModes(app)
        let group = plan.teamID + "." + plan.helperIdentifier
        let helperRights = try write(["com.apple.application-identifier": group, "com.apple.developer.team-identifier": plan.teamID,
                                      "keychain-access-groups": [group]], in: work, name: "helper.entitlements")
        try codesign(nested, identifier: plan.helperIdentifier, entitlements: helperRights, signing: signing)
        try pin(helper: nested, in: app)
        let appRights = entitlements.isEmpty ? nil : try write(entitlements, in: work, name: "app.entitlements")
        try codesign(app, identifier: nil, entitlements: appRights, signing: signing)
        try normalizeModes(app)

        let report = IntegrationDiagnostics.inspect(app: app)
        guard !report.hasFailure else { throw SealingError.doctorFoundProblems(report) }
        guard renamex_np(app.path, output.path, UInt32(RENAME_EXCL)) == 0 else { throw SealingError.refused("The finished app could not be moved to the output folder.") }
        return report
    }

    /// The rights the app is signed with, which are also sealed in its configuration.
    static func hostEntitlements(_ app: URL, file: URL?) throws -> [String: Any] {
        if let file {
            guard let data = try? Data(contentsOf: file), let values = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
                else { throw SealingError.refused("The entitlements file can't be read.") }
            guard !data.contains(Data("$(".utf8)) else { throw SealingError.refused("The entitlements file still has Xcode variables such as $(AppIdentifierPrefix). Write their real values.") }
            return values
        }
        var code: SecStaticCode?, info: CFDictionary?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return [:] }
        return (info as? [String: Any])?[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
    }

    /// Everything before the first signature.
    static func assemble(app: URL, plan: SealingPlan, helper: URL, profile: URL, entitlements: [String: Any]) throws -> URL {
        let infoFile = app.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: infoFile), var info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
            else { throw SealingError.refused("The app has no readable Info.plist.") }
        let helpers = app.appendingPathComponent("Contents/Helpers"), nested = helpers.appendingPathComponent(VerqodConfiguration.stockHelperName)
        info["VerqodConfiguration"] = nil
        info[HelperPin.field] = nil
        let configuration = try plan.configuration(for: info, entitlements: entitlements)
        guard let program = info["CFBundleExecutable"] as? String,
              let wanted = try? ProgramFile.processors(of: app.appendingPathComponent("Contents/MacOS/" + program)),
              let offered = try? ProgramFile.processors(of: helper.resolvingSymlinksInPath())
            else { throw SealingError.refused("The app's main program or the helper program is not a 64-bit Mac program.") }
        guard wanted == offered else {
            func names(_ set: Set<Processor>) -> [String] { set.map(\.rawValue).sorted() }
            throw SealingError.refused("The app is built for \(names(wanted).joined(separator: " and ")), but the helper program for \(names(offered).joined(separator: " and ")). "
                                       + "Build verqod with: swift build -c release" + names(wanted).map { " --arch " + $0 }.joined())
        }
        // Sealing again replaces only our own helper.
        if FileManager.default.fileExists(atPath: nested.path) { try FileManager.default.removeItem(at: nested) }
        let programs = nested.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: programs, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: helper.resolvingSymlinksInPath(), to: programs.appendingPathComponent(VerqodConfiguration.stockHelperExecutable))
        do { try FileManager.default.copyItem(at: profile, to: nested.appendingPathComponent("Contents/embedded.provisionprofile")) }
        catch { throw SealingError.refused("The helper's provisioning profile can't be read.") }
        var helperInfo: [String: Any] = [
            "CFBundleIdentifier": plan.helperIdentifier, "CFBundleExecutable": VerqodConfiguration.stockHelperExecutable, "CFBundleName": "VerqodHelper",
            "CFBundlePackageType": "APPL", "CFBundleInfoDictionaryVersion": "6.0", "LSUIElement": true, "VerqodConfiguration": configuration]
        for key in ["CFBundleShortVersionString", "CFBundleVersion", "LSMinimumSystemVersion"] { helperInfo[key] = info[key] }
        info["VerqodConfiguration"] = configuration
        try save(info, to: infoFile)
        try save(helperInfo, to: nested.appendingPathComponent("Contents/Info.plist"))
        return nested
    }

    private static func pin(helper: URL, in app: URL) throws {
        let infoFile = app.appendingPathComponent("Contents/Info.plist")
        let program = helper.appendingPathComponent("Contents/MacOS").appendingPathComponent(VerqodConfiguration.stockHelperExecutable)
        guard let processors = try? ProgramFile.processors(of: program), let codeIDs = try? SignedSlices.codeIDs(of: helper, processors: processors),
              var info = try PropertyListSerialization.propertyList(from: Data(contentsOf: infoFile), format: nil) as? [String: Any]
            else { throw SealingError.refused("The signed helper has no readable signature.") }
        info[HelperPin.field] = HelperPin.value(for: codeIDs)
        try save(info, to: infoFile)
    }

    private static func save(_ values: [String: Any], to file: URL) throws {
        try PropertyListSerialization.data(fromPropertyList: values, format: .xml, options: 0).write(to: file, options: .atomic)
    }
    private static func write(_ values: [String: Any], in folder: URL, name: String) throws -> URL {
        let file = folder.appendingPathComponent(name)
        try save(values, to: file)
        return file
    }

    /// Folders and programs 755, other files 644, as the update archive needs them.
    private static func normalizeModes(_ app: URL) throws {
        let walker = FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil)
        for item in [app] + (walker?.allObjects as? [URL] ?? []) {
            var node = stat()
            guard lstat(item.path, &node) == 0, node.st_mode & S_IFMT != S_IFLNK else { continue }
            let mode: mode_t = node.st_mode & S_IFMT == S_IFDIR || node.st_mode & 0o111 != 0 ? 0o755 : 0o644
            guard node.st_mode & 0o7777 == mode || chmod(item.path, mode) == 0 else { throw SealingError.refused("The permissions of \(item.lastPathComponent) can't be set.") }
        }
    }

    private static func codesign(_ bundle: URL, identifier: String?, entitlements: URL?, signing: Signing) throws {
        var arguments = ["--force", "--sign", signing.identity, "--options", "runtime", "--timestamp"]
        if let keychain = signing.keychain { arguments += ["--keychain", keychain] }
        if let identifier { arguments += ["--identifier", identifier] }
        if let entitlements { arguments += ["--entitlements", entitlements.path] }
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        process.arguments = arguments + [bundle.path]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw SealingError.tool(String(decoding: output.suffix(2000), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }
}
