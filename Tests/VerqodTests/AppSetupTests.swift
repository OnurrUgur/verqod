import XCTest
@testable import Verqod

/// Real Git with local remotes, a pretended GitHub and Apple, and temporary keys.
final class AppSetupTests: XCTestCase {
    private final class World {
        var exists = false, pages = false, html = "https://me.github.io/Demo-updates/", notary = true, yes = true, failPages = false
        var profile: [String: Any] = [:], answers: [String: String] = [:]
        var calls: [String] = [], questions: [String] = [], asked: [String] = [], said: [String] = []
        func count(_ start: String) -> Int { calls.filter { $0.hasPrefix(start) }.count }
    }
    private var folder: URL!, app: URL!, plan: URL!, settings: URL!, world = World()

    override func setUpWithError() throws {
        world = World()
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("setup-" + UUID().uuidString)
        let source = folder.appendingPathComponent("code/Demo")
        app = folder.appendingPathComponent("built/My Demo.app"); plan = source.appendingPathComponent("verqod.json"); settings = folder.appendingPathComponent("settings")
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "test.example.app"], format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        try git(["init", "-q"], source)
        try git(["remote", "add", "origin", "git@github.com:me/Demo.git"], source)
        world.profile = ["Entitlements": ["com.apple.application-identifier": "ABCDE12345.test.example.app.verqod-helper"], "ProvisionsAllDevices": true, "ExpirationDate": Date(timeIntervalSinceNow: 1e6)]
        world.answers = ["root key": path("keys/root"), "release key": path("keys/release"), "folder for": path("updates"), "downloaded profile": path("helper.provisionprofile"), "notarytool": "notary"]
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

    private func path(_ name: String) -> String { folder.appendingPathComponent(name).path }
    @discardableResult
    private func git(_ arguments: [String], _ place: URL) throws -> String {
        let result = try ReleaseTools.execute(["git", "-C", place.path] + arguments)
        guard result.status == 0 else { throw ReleaseError.tool("git", result.problem) }
        return result.output
    }
    private var remote: URL { folder.appendingPathComponent("me/Demo-updates") }
    private var published: [String] { ((try? git(["ls-tree", "-r", "--name-only", "main"], remote)) ?? "").split(separator: "\n").map(String.init).sorted() }

    private func setup(team: String? = nil, signed: String? = "ABCDE12345") -> AppSetup {
        let world = self.world
        let tools = ReleaseTools(run: { [self] arguments in
            let line = arguments.joined(separator: " ")
            world.calls.append(line)
            let pages = #"{"html_url":"\#(world.html)","source":{"branch":"main","path":"/"}}"#
            switch arguments[0] {
            case "git": return try ReleaseTools.execute(arguments)
            case "gh" where line.hasPrefix("gh repo create"):
                XCTAssertTrue(arguments.contains("--public"))
                try FileManager.default.createDirectory(at: remote, withIntermediateDirectories: true)
                try git(["init", "-q", "--bare", "-b", "main"], remote)
                world.exists = true
            case "gh" where line.hasPrefix("gh repo clone"):
                let result = try ReleaseTools.execute(["git", "clone", "-q", remote.path, arguments[4]])
                for (key, value) in [("user.name", "Test"), ("user.email", "test@example.invalid"), ("commit.gpgsign", "false")] { try git(["config", key, value], URL(fileURLWithPath: arguments[4])) }
                return result
            case "gh" where line.contains("-X POST"):
                if world.failPages { return .init(status: 1, problem: "no network") }
                world.pages = true
                return .init(status: 0, output: pages)
            case "gh" where line.hasSuffix("/pages"): return world.pages ? .init(status: 0, output: pages) : .init(status: 1, problem: "gh: Not Found (HTTP 404)")
            case "gh": return world.exists ? .init(status: 0) : .init(status: 1, problem: "gh: Not Found (HTTP 404)")
            case "security" where arguments[1] == "cms":
                return .init(status: 0, output: String(decoding: try PropertyListSerialization.data(fromPropertyList: world.profile, format: .xml, options: 0), as: UTF8.self))
            case "security":
                return .init(status: 0, output: "  1) AAAA \"Developer ID Application: Me (ABCDE12345)\"\n  2) BBBB \"Developer ID Application: Firm (ZZZZZ12345)\"\n")
            case "xcrun": return .init(status: world.notary ? 0 : 69)
            default: break
            }
            return .init(status: 0)
        }, pack: { _, _ in throw ReleaseError.refused("not used") }, published: { _ in throw ReleaseError.refused("not used") }, pause: {},
           confirm: { world.questions.append($0); return world.yes }, say: { world.said.append($0) })
        var setup = AppSetup(.init(app: app, plan: plan, team: team, settings: settings), tools: tools) { question, suggestion in
            world.asked.append(question)
            return world.answers.first { question.contains($0.key) }?.value ?? suggestion
        }
        setup.signedTeam = { _ in signed }
        return setup
    }
    private func assertRefused(_ text: String, line: UInt = #line, _ body: () throws -> Void) {
        XCTAssertThrowsError(try body(), line: line) { XCTAssertTrue("\($0)".contains(text), "\($0)", line: line) }
    }

    func testOneRunMakesEverythingThatReleaseNeeds() throws {
        XCTAssertTrue(try setup().run())
        XCTAssertEqual(world.questions.count, 1)
        XCTAssertTrue(world.questions[0].contains("PUBLIC repository"))
        let made = try SealingPlan.read(plan)
        XCTAssertEqual(made.metadataBase, "https://me.github.io/Demo-updates/stable/")
        XCTAssertEqual(made.releaseBase, "https://github.com/me/Demo/releases/download/")
        XCTAssertEqual([made.teamID, made.assetPrefix, made.helperIdentifier], ["ABCDE12345", "MyDemo-", "test.example.app.verqod-helper"])
        XCTAssertEqual(made.rootPublicKey, try SigningKeyFile.publicKey(of: folder.appendingPathComponent("keys/root")))
        let saved = try DeveloperSettings.read(for: made, in: settings)
        XCTAssertEqual([saved.releaseKey, saved.feed, saved.helperProfile, saved.notaryProfile], [path("keys/release"), path("updates/stable"), path("helper.provisionprofile"), "notary"])
        // Release accepts what setup left behind.
        try FeedSigner.check(product: "test.example.app", rootPublicKey: made.rootPublicKey, version: "1.0.0", build: 1,
                             releaseKey: URL(fileURLWithPath: XCTUnwrap(saved.releaseKey)), feed: URL(fileURLWithPath: XCTUnwrap(saved.feed)))
        XCTAssertNoThrow(try ReleasePublisher(.init(plan: made, releaseKey: folder, feed: folder, days: 30), tools: setup().tools))
        XCTAssertEqual(published, [".gitignore", ".nojekyll", "README.md"], "no key and nothing unsigned is published")
    }

    func testANoChangesNothing() throws {
        world.yes = false
        XCTAssertFalse(try setup().run())
        XCTAssertFalse(world.exists)
        for name in ["keys", "updates", "settings", "code/Demo/verqod.json"] { XCTAssertFalse(FileManager.default.fileExists(atPath: path(name)), name) }
    }

    func testItContinuesWhereItStopped() throws {
        world.failPages = true
        assertRefused("no network") { _ = try setup().run() }
        let root = try SigningKeyFile.publicKey(of: folder.appendingPathComponent("keys/root"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: plan.path))
        world.failPages = false; world.answers["downloaded profile"] = ""
        XCTAssertFalse(try setup().run(), "Apple's profile is still missing")
        XCTAssertEqual(try SealingPlan.read(plan).rootPublicKey, root)
        let bytes = try Data(contentsOf: plan)
        world.answers["downloaded profile"] = path("helper.provisionprofile"); world.notary = false
        XCTAssertFalse(try setup().run())
        world.notary = true; world.asked = []
        XCTAssertTrue(try setup().run())
        XCTAssertEqual(world.asked.count, 1, "only what was still missing")
        XCTAssertEqual(world.questions.count, 2, "the two runs that could still make something")
        XCTAssertEqual(world.count("gh repo create"), 1)
        XCTAssertEqual(try Data(contentsOf: plan), bytes)
        let history = try FileManager.default.subpathsOfDirectory(atPath: path("updates/stable/history"))
        XCTAssertEqual(history.filter { $0.contains("authorization-") }.count, 1)
    }

    func testAMissingKeyIsNeverReplacedForAnExistingPlan() throws {
        XCTAssertTrue(try setup().run())
        try FileManager.default.removeItem(atPath: path("keys/root"))
        assertRefused("is missing") { _ = try setup().run() }
        XCTAssertFalse(FileManager.default.fileExists(atPath: path("keys/root")))
        _ = try SigningKeyFile.create(at: folder.appendingPathComponent("keys/root"))
        assertRefused("not the root key") { _ = try setup().run() }
    }

    func testAForeignRepositoryFolderOrAddressIsRefused() throws {
        try FileManager.default.createDirectory(atPath: path("updates"), withIntermediateDirectories: true)
        assertRefused("not a checkout") { _ = try setup().run() }
        try FileManager.default.removeItem(atPath: path("updates"))
        try git(["clone", "-q", remote.path, path("updates")], folder)
        try Data("mine".utf8).write(to: folder.appendingPathComponent("updates/index.html"))
        assertRefused("something else") { _ = try setup().run() }
        try FileManager.default.removeItem(atPath: path("updates/index.html"))
        world.html = "http://example.test/Demo-updates/"
        assertRefused("Enforce HTTPS") { _ = try setup().run() }
        world.html = "https://example.test/Demo-updates"
        XCTAssertTrue(try setup().run())
        XCTAssertEqual(try SealingPlan.read(plan).metadataBase, "https://example.test/Demo-updates/stable/", "a domain of your own")
        try git(["remote", "set-url", "origin", "https://example.test/me/Demo"], plan.deletingLastPathComponent())
        assertRefused("not a checkout of a GitHub") { _ = try setup().run() }
    }

    func testOnlyTheRightProfileIsAccepted() throws {
        let right = world.profile
        for (change, text) in [(["ProvisionsAllDevices": false] as [String: Any], "not a Developer ID"), (["ExpirationDate": Date(timeIntervalSinceNow: -10)], "expired"),
                               (["Entitlements": ["com.apple.application-identifier": "ABCDE12345.test.example.app"]], "another identifier")] {
            world.profile = right.merging(change) { $1 }; world.said = []
            XCTAssertFalse(try setup().run())
            XCTAssertTrue(world.said.contains { $0.contains(text) }, text)
        }
    }

    func testTheTeamIsNeverGuessed() throws {
        assertRefused("several teams") { _ = try setup(signed: nil).run() }
        assertRefused("10 letters") { _ = try setup(team: "abc").run() }
        XCTAssertTrue(try setup(team: "ZZZZZ12345", signed: nil).runWithProfile(world: { self.world.profile["Entitlements"] = ["com.apple.application-identifier": "ZZZZZ12345.test.example.app.verqod-helper"] }))
        XCTAssertEqual(try SealingPlan.read(plan).teamID, "ZZZZZ12345")
    }
}

private extension AppSetup {
    func runWithProfile(world change: () -> Void) throws -> Bool { change(); return try run() }
}
