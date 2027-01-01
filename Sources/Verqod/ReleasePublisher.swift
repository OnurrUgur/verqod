import Foundation

/// Why `verqod release` stopped.
package enum ReleaseError: Error, Equatable, CustomStringConvertible {
    case refused(String), tool(String, String)
    package var description: String {
        switch self {
        case .refused(let reason): return reason
        case .tool(let name, let output): return "\(name) failed: \(output)"
        }
    }
}

/// Everything a release does outside this process, so that tests can replace it.
package struct ReleaseTools {
    package struct Result: Sendable {
        let status: Int32, output: String, problem: String
        package init(status: Int32, output: String = "", problem: String = "") { self.status = status; self.output = output; self.problem = problem }
    }
    /// Runs a program with these arguments, never through a shell.
    var run: ([String]) throws -> Result
    var pack: (URL, URL) throws -> PackagedUpdate
    var published: (SealingPlan) async throws -> FeedStatus
    var pause: () async throws -> Void
    /// The only question. Anything but a clear yes means no.
    var confirm: (String) -> Bool
    var say: (String) -> Void

    package static func live(confirm: @escaping (String) -> Bool, say: @escaping (String) -> Void) -> ReleaseTools {
        ReleaseTools(run: execute, pack: { try UpdatePackager.pack(app: $0, into: $1) }, published: { try await FeedStatus.published($0, warnDays: 0) },
                     pause: { try await Task.sleep(nanoseconds: 15_000_000_000) }, confirm: confirm, say: say)
    }

    package static func execute(_ arguments: [String]) throws -> Result {
        // Messages go to a file: two pipes read one after the other could block the program.
        let messages = FileManager.default.temporaryDirectory.appendingPathComponent("verqod-run-" + UUID().uuidString)
        guard FileManager.default.createFile(atPath: messages.path, contents: nil, attributes: [.posixPermissions: 0o600]) else { throw ReleaseError.refused("The temporary folder can't be written.") }
        defer { try? FileManager.default.removeItem(at: messages) }
        let process = Process(), pipe = Pipe(), errors = try FileHandle(forWritingTo: messages)
        defer { try? errors.close() }
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = arguments
        process.environment = ProcessInfo.processInfo.environment.merging(["GIT_TERMINAL_PROMPT": "0", "GH_PROMPT_DISABLED": "1", "LC_ALL": "C"]) { $1 }
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = errors
        try process.run()
        let output = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
        process.waitUntilExit()
        return Result(status: process.terminationStatus, output: String(decoding: output, as: UTF8.self),
                      problem: String(decoding: (try? Data(contentsOf: messages)) ?? Data(), as: UTF8.self))
    }

    @discardableResult
    func need(_ arguments: [String]) throws -> String {
        let result = try run(arguments)
        guard result.status == 0 else {
            if result.status == 127 { throw ReleaseError.refused("\(arguments[0]) is not installed.") }
            let text = [result.problem, result.output].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.first { !$0.isEmpty } ?? "no message"
            throw ReleaseError.tool(arguments.prefix(3).joined(separator: " "), String(text.suffix(2000)))
        }
        return result.output
    }
}

/// Takes a built app to its users: seal, notarize, pack, GitHub release, signed feed.
///
/// Nothing becomes public before one confirmation. Until then there is only a
/// draft release, and the feed was signed in a temporary copy to learn early
/// whether installed apps would accept it. Each step looks at what is already
/// there, so running it again with the finished archive continues a stopped release.
package struct ReleasePublisher {
    package struct Options {
        let plan: SealingPlan, releaseKey: URL, feed: URL, days: Int
        package init(plan: SealingPlan, releaseKey: URL, feed: URL, days: Int) {
            self.plan = plan; self.releaseKey = releaseKey; self.feed = feed.standardizedFileURL; self.days = days
        }
    }
    package struct Preparation {
        let helper: URL, signing: AppSealer.Signing, notaryProfile: String, output: URL
        package init(helper: URL, signing: AppSealer.Signing, notaryProfile: String, output: URL) {
            self.helper = helper; self.signing = signing; self.notaryProfile = notaryProfile; self.output = output
        }
    }
    package enum Outcome: Equatable { case published, waiting }

    let options: Options, tools: ReleaseTools
    /// `owner/name` on GitHub, from the address that is sealed in the app.
    let repository: String
    var seal: (URL, SealingPlan, Preparation, URL) throws -> Void = { app, plan, preparation, output in
        _ = try AppSealer.seal(app: app, plan: plan, helper: preparation.helper, signing: preparation.signing, output: output)
    }

    package init(_ options: Options, tools: ReleaseTools) throws {
        guard let match = options.plan.releaseBase.wholeMatch(of: #/https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9._-]+)/releases/download//#)
            else { throw ReleaseError.refused("verqod release works with GitHub Releases, so releaseBase must look like https://github.com/me/app/releases/download/. For another host, use seal, pack and sign.") }
        guard (1...30).contains(options.days) else { throw ReleaseError.refused("A manifest lasts 1 to 30 days.") }
        self.options = options; self.tools = tools; repository = String(match.1)
    }

    /// The Developer ID certificate of this team, when there is exactly one.
    package static func identity(team: String, keychain: String?, tools: ReleaseTools) throws -> String {
        let list = try tools.need(["security", "find-identity", "-v", "-p", "codesigning"] + (keychain.map { [$0] } ?? []))
        let found = Set(list.split(separator: "\n").filter { $0.contains("\"Developer ID Application: ") && $0.hasSuffix("(\(team))\"") }
            .compactMap { $0.split(separator: " ").dropFirst().first.map(String.init) })
        guard found.count == 1, let only = found.first else {
            throw ReleaseError.refused(found.isEmpty ? "The Keychain has no Developer ID Application certificate for team \(team)."
                                       : "The Keychain has \(found.count) Developer ID Application certificates for team \(team). Choose one with --identity.")
        }
        return only
    }

    // MARK: From the built app to the archive

    /// Seals, notarizes and packs the app. Returns the archive.
    package func prepare(app: URL, _ preparation: Preparation) throws -> URL {
        let app = app.standardizedFileURL
        guard let info = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist")) as? [String: Any],
              let product = info["CFBundleIdentifier"] as? String, let version = info["CFBundleShortVersionString"] as? String, (try? StableVersion(version)) != nil,
              let build = (info["CFBundleVersion"] as? String).flatMap(UInt64.init)
            else { throw ReleaseError.refused("The app's Info.plist needs an identifier, a version such as 1.4.0 and a whole-number build.") }
        // Everything that can be known now, before minutes of waiting for Apple.
        try checkFeed(version: version, build: build)
        try FeedSigner.check(product: product, rootPublicKey: options.plan.rootPublicKey, version: version, build: build, releaseKey: options.releaseKey, feed: options.feed)
        try checkTag(version)
        if let release = try release(version), !release.isDraft { throw ReleaseError.refused("Version \(version) is already published. Use a new version and build. To finish a release that stopped, give its .aar file instead of the app.") }

        let folder = preparation.output.standardizedFileURL.appendingPathComponent(version), name = options.plan.assetPrefix + version
        let archive = folder.appendingPathComponent(name + ".aar")
        guard !FileManager.default.fileExists(atPath: folder.path) else {
            throw ReleaseError.refused(FileManager.default.fileExists(atPath: archive.path)
                ? "\(archive.path) already exists. Give that file instead of the app to continue, or delete the folder to start again."
                : "\(folder.path) already exists. Delete it or choose another --output.")
        }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var finished = false
        defer { if !finished { try? FileManager.default.removeItem(at: folder) } }

        tools.say("Adding the update helper and signing…")
        let sealed = folder.appendingPathComponent(app.lastPathComponent)
        try seal(app, options.plan, preparation, sealed)
        tools.say("Waiting for Apple to notarize the app. This can take several minutes…")
        try notarize(sealed, profile: preparation.notaryProfile)
        tools.say("Packing…")
        // People who don't have the app yet download this one.
        try tools.need(["ditto", "-c", "-k", "--keepParent", sealed.path, folder.appendingPathComponent(name + ".zip").path])
        guard try tools.pack(sealed, folder).file == archive.lastPathComponent else { throw ReleaseError.refused("The archive has an unexpected name.") }
        finished = true
        return archive
    }

    private func notarize(_ app: URL, profile: String) throws {
        struct Verdict: Decodable { let id: String?, status: String? }
        let upload = app.deletingLastPathComponent().appendingPathComponent(".notarize.zip")
        defer { try? FileManager.default.removeItem(at: upload) }
        try tools.need(["ditto", "-c", "-k", "--keepParent", app.path, upload.path])
        let answer = try tools.need(["xcrun", "notarytool", "submit", upload.path, "--keychain-profile", profile, "--wait", "--timeout", "45m", "--output-format", "json"])
        let verdict = try? JSONDecoder().decode(Verdict.self, from: Data(answer.utf8))
        guard verdict?.status == "Accepted" else {
            let log = verdict?.id.flatMap { try? tools.need(["xcrun", "notarytool", "log", $0, "--keychain-profile", profile]) } ?? ""
            throw ReleaseError.refused("Apple did not accept the app (\(verdict?.status ?? "no answer")).\n\(log.suffix(4000))")
        }
        try tools.need(["xcrun", "stapler", "staple", "-q", app.path])
    }

    // MARK: From the archive to the users

    package func publish(archive: URL) async throws -> Outcome {
        guard let file = try? PrivateFile.copy(of: archive, maximum: ArchiveLimits.production.maximumTotalBytes) else { throw ReleaseError.refused("The archive can't be read.") }
        let app = try FeedSigner.sealedApp(in: file), plan = options.plan, version = app.version
        guard app.rootPublicKey == Data(base64Encoded: plan.rootPublicKey), app.releaseBase == plan.releaseBase, app.assetPrefix == plan.assetPrefix,
              app.terms.text("ManifestURL") == plan.metadataBase + FeedSigner.manifestName
            else { throw ReleaseError.refused("The app in this archive was sealed with another plan than this verqod.json.") }
        guard archive.lastPathComponent == app.assetPrefix + version + ".aar" else { throw ReleaseError.refused("The archive must be named \(app.assetPrefix + version).aar, as verqod pack wrote it.") }
        let title = try checkNotarized(file)
        let current = try checkFeed(version: version, build: app.build)
        try checkTag(version)
        try rehearse(file, app)
        let isPublic = try offerDraft(archive, file, version: version, title: title)

        let question = """

        Ready to publish \(title) \(version) (build \(app.build)).

          GitHub   \(isPublic ? "already public" : "the draft becomes public"): https://github.com/\(repository)/releases/tag/v\(version)
          updates  installed copies are offered this version

        People can install it at once, so this can't be taken back. Publish?
        """
        guard tools.confirm(question) else {
            tools.say("Not published.\(isPublic ? "" : " The draft stays on GitHub.") To continue later, run verqod release again with \(archive.path)")
            return .waiting
        }
        if !isPublic {
            try tools.need(["gh", "release", "edit", "v" + version, "--repo", repository, "--draft=false"])
            guard let release = try release(version), !release.isDraft, release.holds(archive.lastPathComponent, file.sha256)
                else { throw ReleaseError.refused("GitHub doesn't show the published release with this archive. The feed was not changed. Look at the release, then run this again with \(archive.path)") }
        }
        // Only now: the feed must never offer an archive that can't be downloaded.
        if !current {
            _ = try FeedSigner.sign(file: file, app: app, releaseKey: options.releaseKey, days: options.days, feed: options.feed, now: Date())
        }
        try pushFeed(version)
        try await waitUntilOffered()
        tools.say("Published. Installed copies of \(title) now find version \(version).")
        return .published
    }

    /// Checks the app inside the archive, not one that lies next to it. Returns the app's name.
    private func checkNotarized(_ file: PrivateFile) throws -> String {
        guard let root = FeedSigner.firstEntryName(file) else { throw ReleaseError.refused("This is not an archive that verqod pack wrote.") }
        let parsed = try UpdatePackager.readBack(file, root: root), stage = try FixtureStage.create(from: parsed)
        defer { try? FileManager.default.removeItem(at: stage.root) }
        try stage.verifyExactContents(parsed)
        let app = try stage.verifiedAppURL().path
        try tools.need(["xcrun", "stapler", "validate", "-q", app])
        try tools.need(["spctl", "--assess", "--type", "execute", app])
        return String(root.dropLast(".app".count))
    }

    /// Signs in a copy of the feed. A refusal then comes before anything is public.
    private func rehearse(_ file: PrivateFile, _ app: FeedSigner.SealedApp) throws {
        let copy = FileManager.default.temporaryDirectory.appendingPathComponent("verqod-feed-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: copy, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: copy) }
        for name in Self.feedFiles where FileManager.default.fileExists(atPath: options.feed.appendingPathComponent(name).path) {
            try FileManager.default.copyItem(at: options.feed.appendingPathComponent(name), to: copy.appendingPathComponent(name))
        }
        _ = try FeedSigner.sign(file: file, app: app, releaseKey: options.releaseKey, days: options.days, feed: copy, now: Date())
    }

    // MARK: GitHub release

    struct Release: Decodable {
        struct Asset: Decodable { let name: String, digest: String? }
        let isDraft: Bool, assets: [Asset]
        func holds(_ name: String, _ sha256: String) -> Bool { assets.contains { $0.name == name && $0.digest == "sha256:" + sha256 } }
    }
    private func release(_ version: String) throws -> Release? {
        let arguments = ["gh", "release", "view", "v" + version, "--repo", repository, "--json", "isDraft,assets"], result = try tools.run(arguments)
        if result.status == 1, result.problem.trimmingCharacters(in: .whitespacesAndNewlines) == "release not found" { return nil }
        guard let release = try? JSONDecoder().decode(Release.self, from: Data(result.status == 0 ? result.output.utf8 : try tools.need(arguments).utf8))
            else { throw ReleaseError.refused("The answer of gh about the release can't be read.") }
        return release
    }

    /// The tag says which source the release came from. A missing one would be made from whatever the main branch holds.
    private func checkTag(_ version: String) throws {
        let result = try tools.run(["gh", "api", "repos/\(repository)/git/ref/tags/v\(version)", "--silent"])
        guard result.status != 0 else { return }
        guard result.problem.contains("HTTP 404") else { throw ReleaseError.tool("gh api", String(result.problem.suffix(2000))) }
        throw ReleaseError.refused("\(repository) has no tag v\(version) yet. Tag the commit you built: git tag v\(version) && git push origin v\(version)")
    }

    /// Makes sure GitHub holds this archive. Returns whether the release is public already.
    private func offerDraft(_ archive: URL, _ file: PrivateFile, version: String, title: String) throws -> Bool {
        let name = archive.lastPathComponent, download = archive.deletingPathExtension().appendingPathExtension("zip")
        let before = try release(version)
        if let before, before.holds(name, file.sha256) { return !before.isDraft }
        let files = [archive.path] + (FileManager.default.fileExists(atPath: download.path) ? [download.path] : [])
        switch before {
        case .some(let release) where !release.isDraft:
            throw ReleaseError.refused("Version \(version) is already published without this archive. Use a new version and build.")
        case .some:
            tools.say("Uploading to the draft release…")
            try tools.need(["gh", "release", "upload", "v" + version] + files + ["--repo", repository, "--clobber"])
        case nil:
            tools.say("Uploading a draft release…")
            try tools.need(["gh", "release", "create", "v" + version] + files + ["--repo", repository, "--draft", "--verify-tag", "--title", title + " " + version, "--generate-notes"])
        }
        guard let after = try release(version), after.isDraft, after.holds(name, file.sha256) else { throw ReleaseError.refused("GitHub doesn't show a draft release with this archive.") }
        return false
    }

    // MARK: Feed

    private static let feedFiles = [FeedSigner.authorizationName, FeedSigner.manifestName, "history"]
    private func git(_ arguments: String...) -> [String] { ["git", "-C", options.feed.path] + arguments }

    /// The feed folder must be up to date, with no changes but ours. Returns whether its manifest offers this version already.
    @discardableResult
    private func checkFeed(version: String, build: UInt64) throws -> Bool {
        let status = try? FeedStatus.folder(options.feed, rootPublicKey: options.plan.rootPublicKey, warnDays: 0)
        let current = status.map { $0.version == version && $0.build == build && $0.problems.isEmpty } ?? false
        do { try tools.need(git("rev-parse", "--abbrev-ref", "@{upstream}")) } catch {
            throw ReleaseError.refused("\(options.feed.path) must be a folder in a Git repository whose branch is connected to GitHub.")
        }
        try tools.need(git("fetch", "--quiet"))
        let counts = try tools.need(git("rev-list", "--left-right", "--count", "HEAD...@{upstream}")).split(whereSeparator: \.isWhitespace).compactMap { Int($0) }
        guard counts.count == 2, counts[1] == 0 else { throw ReleaseError.refused("The feed on GitHub is newer than \(options.feed.path). Run git pull there first.") }
        let changes = try tools.need(git("status", "--porcelain", "--untracked-files=all")).split(separator: "\n").filter { line in
            // A new authorization waits here for the next signature.
            let name = line.split(separator: "/").last ?? ""
            return !(line.hasPrefix("?? ") && (name == ".lock" || name.hasPrefix("authorization-")))
        }
        guard current || (counts[0] == 0 && changes.isEmpty) else {
            throw ReleaseError.refused("The repository of \(options.feed.path) has changes that are not on GitHub. Push or undo them first:\n\(changes.joined(separator: "\n"))")
        }
        return current
    }

    private func pushFeed(_ version: String) throws {
        let paths = ["--"] + Self.feedFiles + [":(exclude)history/.lock"]
        try tools.need(git("add") + paths)
        let staged = try tools.run(git("diff", "--cached", "--quiet") + paths)
        if staged.status == 1 { try tools.need(git("commit", "--quiet", "-m", "Offer version \(version)") + paths) }
        else if staged.status != 0 { throw ReleaseError.tool("git diff", String(staged.problem.suffix(2000))) }
        try tools.need(git("push", "--quiet"))
    }

    private func waitUntilOffered() async throws {
        let wanted = try FeedStatus.folder(options.feed, rootPublicKey: options.plan.rootPublicKey, warnDays: 0)
        tools.say("Waiting until the update addresses show the new version…")
        for attempt in 0..<80 { // 20 minutes: GitHub Pages may keep the old files for 10
            if attempt > 0 { try await tools.pause() }
            if let status = try? await tools.published(options.plan), status.version == wanted.version, status.build == wanted.build,
               status.manifestExpires == wanted.manifestExpires { return }
        }
        throw ReleaseError.refused("The release is public and the feed was pushed, but \(options.plan.metadataBase) does not show it yet. Check where that folder is published, then run verqod status --plan verqod.json.")
    }
}
