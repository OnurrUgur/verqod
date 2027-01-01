import Foundation

/// Where one developer keeps the files that `verqod release` needs. Paths and
/// names only, never a key. Kept outside the app's repository.
package struct DeveloperSettings: Codable, Equatable, Sendable {
    package var releaseKey: String?, rootKey: String?, feed: String?, helperProfile: String?, notaryProfile: String?
    package init() {}

    package static var folder: URL { URL.applicationSupportDirectory.appending(path: "verqod") }
    /// The helper identifier is different for every app and is in every plan.
    static func file(for plan: SealingPlan, in folder: URL) throws -> URL {
        guard isSafeProduct(plan.helperIdentifier) else { throw ReleaseError.refused("helperIdentifier in verqod.json is not an identifier.") }
        return folder.appendingPathComponent(plan.helperIdentifier + ".json")
    }
    package static func read(for plan: SealingPlan, in folder: URL = folder) throws -> DeveloperSettings {
        let file = try file(for: plan, in: folder)
        guard FileManager.default.fileExists(atPath: file.path) else { return DeveloperSettings() }
        guard let data = try? Data(contentsOf: file), let settings = try? JSONDecoder().decode(DeveloperSettings.self, from: data)
            else { throw ReleaseError.refused("\(file.path) can't be read. Delete it and run verqod setup again.") }
        return settings
    }
    func write(for plan: SealingPlan, in folder: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try encoder.encode(self).write(to: Self.file(for: plan, in: folder), options: .atomic)
        } catch let error as ReleaseError { throw error } catch { throw ReleaseError.refused("The settings can't be saved in \(folder.path).") }
    }
}

/// `verqod setup`: everything an app needs once, for GitHub Releases and GitHub Pages.
///
/// It looks at what is there before each step and never replaces a key, a plan
/// or a repository, so it can be run again after any stop.
package struct AppSetup {
    package struct Options {
        let app: URL, plan: URL, team: String?, settings: URL
        package init(app: URL, plan: URL, team: String?, settings: URL = DeveloperSettings.folder) {
            self.app = app.standardizedFileURL; self.plan = plan.standardizedFileURL; self.team = team; self.settings = settings
        }
    }
    let options: Options, tools: ReleaseTools
    /// A question with a suggested answer. An empty answer takes the suggestion.
    let ask: (String, String) -> String
    var signedTeam: (URL) -> String? = Self.team

    package init(_ options: Options, tools: ReleaseTools, ask: @escaping (String, String) -> String) { self.options = options; self.tools = tools; self.ask = ask }

    private struct App { let name: String, product: String, repository: String }

    /// Returns false when something is still missing, such as Apple's profile.
    package func run() throws -> Bool {
        let app = try look(), known = try existingPlan(app)
        var settings = try known.map { try DeveloperSettings.read(for: $0, in: options.settings) } ?? DeveloperSettings()
        let updates = app.repository + "-updates", home = FileManager.default.homeDirectoryForCurrentUser.appending(path: "verqod-keys/" + app.product)
        let team = try known?.teamID ?? team(app)

        if settings.rootKey == nil {
            settings.rootKey = path(ask("Where should the root key be kept? Best on a removable disk; it is needed about every 90 days.", home.appending(path: "root").path))
            settings.releaseKey = path(ask("Where should the release key be kept? It signs every release.", home.appending(path: "release").path))
        }
        if settings.feed == nil {
            let suggestion = options.plan.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(String(updates.split(separator: "/")[1]))
            settings.feed = path(ask("Where should the folder for the update information be?", suggestion.path)) + "/stable"
        }
        guard let rootPath = settings.rootKey, let releasePath = settings.releaseKey, let feedPath = settings.feed else { throw ReleaseError.refused("The saved settings are incomplete. Delete them in \(options.settings.path) and run verqod setup again.") }
        let root = URL(fileURLWithPath: rootPath), release = URL(fileURLWithPath: releasePath), feed = URL(fileURLWithPath: feedPath), site = feed.deletingLastPathComponent()
        guard root != release else { throw FeedError.sameKeyForBothRoles }
        let exists = try repositoryExists(updates)

        if known == nil || !exists || !FileManager.default.fileExists(atPath: feed.path) {
            guard tools.confirm("""

            Setting up updates for \(app.name) (\(app.product), team \(team)).

              keys     \(root.path)
                       \(release.path)
              GitHub   \(exists ? "uses" : "makes the PUBLIC repository") \(updates), published with GitHub Pages
              folder   \(site.path)
              plan     \(options.plan.path), which you commit to your app's repository

            The plan is sealed into every copy of your app and can't be changed later. Continue?
            """) else { tools.say("Nothing was changed."); return false }
        }

        let rootPublic = try key(root, mayCreate: known == nil), releasePublic = try key(release, mayCreate: known == nil)
        if let known, known.rootPublicKey != rootPublic { throw ReleaseError.refused("\(root.path) is not the root key of \(options.plan.lastPathComponent).") }
        let address = try publishedSite(updates, exists: exists, at: site, feed: feed)
        let plan: SealingPlan
        if let known { plan = known } else {
            plan = SealingPlan(teamID: team, bundleID: app.product, rootPublicKey: rootPublic, metadataBase: address + "stable/",
                               releaseBase: "https://github.com/\(app.repository)/releases/download/", assetPrefix: app.name.filter { $0.isASCII && ($0.isLetter || $0.isNumber) } + "-",
                               manualDownloadURL: "https://github.com/\(app.repository)/releases/latest")
        }
        guard plan.metadataBase == address + "stable/" else { throw ReleaseError.refused("\(updates) is published at \(address), but the plan says \(plan.metadataBase).") }
        // Settings first: with a plan but no settings, the next run would not know where the keys are.
        try settings.write(for: plan, in: options.settings)
        if known == nil { try plan.write(to: options.plan) }
        if !FileManager.default.fileExists(atPath: feed.appendingPathComponent("history/epoch").path) {
            _ = try FeedSigner.authorize(product: app.product, rootKey: root, releasePublicKey: releasePublic, days: 90, feed: feed)
        }
        tools.say("Keys, plan and update address are ready.")
        return try finish(app, plan, &settings)
    }

    // MARK: What is there

    private func look() throws -> App {
        guard let info = NSDictionary(contentsOf: options.app.appendingPathComponent("Contents/Info.plist")) as? [String: Any],
              let product = info["CFBundleIdentifier"] as? String, isSafeProduct(product) else { throw ReleaseError.refused("\(options.app.lastPathComponent) is not a built app with an identifier.") }
        let folder = options.plan.deletingLastPathComponent().path
        guard let origin = try? tools.need(["git", "-C", folder, "remote", "get-url", "origin"]).trimmingCharacters(in: .whitespacesAndNewlines),
              let match = origin.wholeMatch(of: #/(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9-]+)/([A-Za-z0-9._-]+?)(?:\.git)?/?/#)
            else { throw ReleaseError.refused("\(folder) is not a checkout of a GitHub repository. Run verqod setup in your app's repository. For another host, use init.") }
        let name = options.app.deletingPathExtension().lastPathComponent
        guard name.contains(where: { $0.isASCII && ($0.isLetter || $0.isNumber) }) else { throw ReleaseError.refused("The app's file name needs a letter from A to Z or a digit.") }
        return App(name: name, product: product, repository: "\(match.1)/\(match.2)")
    }

    private func existingPlan(_ app: App) throws -> SealingPlan? {
        guard FileManager.default.fileExists(atPath: options.plan.path) else { return nil }
        let plan = try SealingPlan.read(options.plan)
        guard plan.releaseBase.lowercased() == "https://github.com/\(app.repository)/releases/download/".lowercased(), options.team == nil || options.team == plan.teamID
            else { throw ReleaseError.refused("\(options.plan.path) belongs to another app or team.") }
        let settings = try DeveloperSettings.read(for: plan, in: options.settings)
        guard settings.rootKey != nil else { throw ReleaseError.refused("\(options.plan.lastPathComponent) exists, but not what setup saved with it. It was made with init or on another Mac. Give verqod release its options by hand.") }
        return plan
    }

    /// The team that signed the app, or the only one with a certificate in the Keychain.
    private func team(_ app: App) throws -> String {
        if let team = options.team ?? signedTeam(options.app) {
            guard team.wholeMatch(of: #/[A-Z0-9]{10}/#) != nil else { throw ReleaseError.refused("A team ID has 10 letters and digits.") }
            return team
        }
        let list = try tools.need(["security", "find-identity", "-v", "-p", "codesigning"])
        let teams = Set(list.matches(of: #/"Developer ID Application: .*\(([A-Z0-9]{10})\)"/#).map { String($0.1) })
        guard teams.count == 1, let only = teams.first else {
            throw ReleaseError.refused(teams.isEmpty ? "The app is not signed and the Keychain has no Developer ID Application certificate. Make one at developer.apple.com first."
                                       : "The Keychain has certificates of several teams: \(teams.sorted().joined(separator: ", ")). Choose one with --team.")
        }
        return only
    }
    private static func team(of app: URL) -> String? {
        var code: SecStaticCode?, info: CFDictionary?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }

    private func path(_ text: String) -> String {
        URL(fileURLWithPath: (text.trimmingCharacters(in: .whitespaces) as NSString).expandingTildeInPath).standardizedFileURL.path
    }

    /// The public half. An existing key is used, and a missing one is made only for a new setup.
    private func key(_ file: URL, mayCreate: Bool) throws -> String {
        if FileManager.default.fileExists(atPath: file.path) { return try SigningKeyFile.publicKey(of: file) }
        guard mayCreate else { throw ReleaseError.refused("\(file.path) is missing. Connect the disk or put the key back; a new key would not fit the apps that are already sealed.") }
        let folder = file.deletingLastPathComponent()
        if !FileManager.default.fileExists(atPath: folder.path) {
            guard !folder.path.hasPrefix("/Volumes/") || FileManager.default.fileExists(atPath: "/Volumes/" + folder.pathComponents[2]) else { throw ReleaseError.refused("The disk \(folder.pathComponents[2]) is not connected.") }
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        return try SigningKeyFile.create(at: file)
    }

    // MARK: GitHub

    private func repositoryExists(_ name: String) throws -> Bool {
        let result = try tools.run(["gh", "api", "repos/" + name, "--silent"])
        if result.status == 0 { return true }
        guard result.problem.contains("HTTP 404") else { throw ReleaseError.tool("gh api", String(result.problem.suffix(2000))) }
        return false
    }

    /// Makes or checks the repository that publishes the feed. Returns its address, ending with a slash.
    private func publishedSite(_ name: String, exists: Bool, at site: URL, feed: URL) throws -> String {
        func git(_ arguments: String...) -> [String] { ["git", "-C", site.path] + arguments }
        if !exists { try tools.need(["gh", "repo", "create", name, "--public", "--description", "Signed update information"]) }
        if !FileManager.default.fileExists(atPath: site.path) { try tools.need(["gh", "repo", "clone", name, site.path]) }
        let origin = (try? tools.need(git("remote", "get-url", "origin")))?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        guard origin.hasSuffix(name.lowercased()) || origin.hasSuffix(name.lowercased() + ".git") else { throw ReleaseError.refused("\(site.path) already exists and is not a checkout of \(name).") }
        let marker = site.appendingPathComponent(".nojekyll")
        if !FileManager.default.fileExists(atPath: marker.path) {
            guard try FileManager.default.contentsOfDirectory(atPath: site.path).allSatisfy({ $0 == ".git" }) else { throw ReleaseError.refused("\(name) already holds something else. Rename it, or use init with another address.") }
            try tools.need(git("checkout", "-q", "-B", "main"))
            try Data().write(to: marker)
            try Data("history/.lock\n".utf8).write(to: site.appendingPathComponent(".gitignore"))
            try Data("# Update information\n\nSigned files that installed apps read to find updates, made with [Verqod](https://github.com/OnurrUgur/verqod). Never edit them by hand, and never delete `history`.\n".utf8)
                .write(to: site.appendingPathComponent("README.md"))
        }
        // Also after a stop between two of these steps.
        try tools.need(git("add", "--", ".nojekyll", ".gitignore", "README.md"))
        if try tools.run(git("diff", "--cached", "--quiet")).status == 1 { try tools.need(git("commit", "--quiet", "-m", "Start the update feed", "--", ".nojekyll", ".gitignore", "README.md")) }
        if try tools.run(git("rev-parse", "--abbrev-ref", "@{upstream}")).status != 0 { try tools.need(git("push", "--quiet", "-u", "origin", "main")) }
        try FileManager.default.createDirectory(at: feed, withIntermediateDirectories: true)

        struct Pages: Decodable { struct Source: Decodable { let branch: String, path: String }; let html_url: String, source: Source? }
        var result = try tools.run(["gh", "api", "repos/\(name)/pages"])
        if result.status != 0 {
            guard result.problem.contains("HTTP 404") else { throw ReleaseError.tool("gh api", String(result.problem.suffix(2000))) }
            result = .init(status: 0, output: try tools.need(["gh", "api", "-X", "POST", "repos/\(name)/pages", "-f", "source[branch]=main", "-f", "source[path]=/"]))
        }
        guard let pages = try? JSONDecoder().decode(Pages.self, from: Data(result.output.utf8)), pages.source?.branch == "main", pages.source?.path == "/"
            else { throw ReleaseError.refused("GitHub Pages of \(name) must publish the main branch from its top folder.") }
        // With a domain of your own, this is that domain. The github.io address would redirect, which apps refuse.
        guard pages.html_url.hasPrefix("https://") else { throw ReleaseError.refused("GitHub Pages publishes \(name) at \(pages.html_url). Switch on Enforce HTTPS in its Pages settings, then run verqod setup again.") }
        return pages.html_url.hasSuffix("/") ? pages.html_url : pages.html_url + "/"
    }

    // MARK: Apple

    private func finish(_ app: App, _ plan: SealingPlan, _ settings: inout DeveloperSettings) throws -> Bool {
        if settings.helperProfile.map({ problem(with: $0, plan) != nil }) ?? true {
            tools.say("""

            One thing only you can do at Apple, in your developer account:
              1. Identifiers, +, App IDs, App: register \(plan.helperIdentifier)
              2. Profiles, +, Developer ID: choose that identifier and your Developer ID certificate, then download the file
            """)
            _ = try? tools.run(["open", "https://developer.apple.com/account/resources/identifiers/list"])
            let answer = ask("Path of the downloaded profile, or Enter to do this later", "")
            guard !answer.trimmingCharacters(in: .whitespaces).isEmpty else { return later("the helper's profile") }
            let file = path(answer)
            if let problem = problem(with: file, plan) { tools.say(problem); return later("the helper's profile") }
            settings.helperProfile = file
            try settings.write(for: plan, in: options.settings)
        }
        if settings.notaryProfile == nil {
            let name = ask("Name of your notarytool profile in the Keychain", "verqod-notary").trimmingCharacters(in: .whitespaces)
            guard try tools.run(["xcrun", "notarytool", "history", "--keychain-profile", name]).status == 0 else {
                tools.say("Apple doesn't accept a profile with that name. Make it once with: xcrun notarytool store-credentials \(name.wholeMatch(of: #/[A-Za-z0-9._-]+/#) != nil ? name : "verqod-notary")")
                return later("the notarytool profile")
            }
            settings.notaryProfile = name
            try settings.write(for: plan, in: options.settings)
        }
        tools.say("""

        Setup is complete. What is left is in your app:
          1. Add the Verqod package and the code from Examples/SampleApp, in the parts marked "Verqod".
          2. Commit \(options.plan.lastPathComponent).
          3. Back up both keys. Without the root key you can't renew the authorization, and installed apps stop finding updates.

        Then release each version with: verqod release path/to/\(app.name).app
        """)
        return true
    }
    private func later(_ what: String) -> Bool {
        tools.say("Everything so far is saved. Run verqod setup again when you have \(what).")
        return false
    }

    /// Why a file can't be the helper's profile, or nil.
    private func problem(with file: String, _ plan: SealingPlan) -> String? {
        guard let text = try? tools.need(["security", "cms", "-D", "-i", file]),
              let profile = try? PropertyListSerialization.propertyList(from: Data(text.utf8), format: nil) as? [String: Any] else { return "\(file) is not a provisioning profile." }
        let wanted = plan.teamID + "." + plan.helperIdentifier, rights = profile["Entitlements"] as? [String: Any]
        guard rights?["com.apple.application-identifier"] as? String == wanted else { return "That profile is for another identifier, not \(plan.helperIdentifier)." }
        guard profile["ProvisionsAllDevices"] as? Bool == true else { return "That is not a Developer ID profile." }
        guard let end = profile["ExpirationDate"] as? Date, end > Date() else { return "That profile has expired." }
        return nil
    }
}
