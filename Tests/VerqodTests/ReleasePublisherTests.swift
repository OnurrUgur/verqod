import XCTest
@testable import Verqod

/// Real Git with a local remote, a pretended GitHub and Apple, temporary keys and a synthetic app.
final class ReleasePublisherTests: XCTestCase {
    /// What the pretended outside world holds and was asked to do.
    private final class World {
        var tag = true, draft: Bool?, assets: [String: String] = [:], notary = "Accepted", answer = true, stapled = true, pushFails = false
        var calls: [String] = [], questions: [String] = [], said: [String] = [], visible = true, pauses = 0
        func count(_ start: String) -> Int { calls.filter { $0.hasPrefix(start) }.count }
    }
    private var folder: URL!, feed: URL!, archive: URL!, releaseKey: URL!, rootKey: URL!
    private var plan: SealingPlan!, world = World()

    override func setUpWithError() throws {
        world = World()
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("release-" + UUID().uuidString)
        feed = folder.appendingPathComponent("site/stable")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try git(["init", "-q", "--bare", "-b", "main", "remote.git"], in: folder)
        try git(["clone", "-q", "remote.git", "site"], in: folder)
        for (key, value) in [("user.name", "Test"), ("user.email", "test@example.invalid"), ("commit.gpgsign", "false")] { try git(["config", key, value]) }
        try git(["checkout", "-q", "-B", "main"])
        try git(["commit", "-q", "--allow-empty", "-m", "start"])
        try git(["push", "-q", "-u", "origin", "main"])
        try FileManager.default.createDirectory(at: feed, withIntermediateDirectories: true)
        rootKey = folder.appendingPathComponent("root"); releaseKey = folder.appendingPathComponent("release")
        plan = SealingPlan(teamID: "ABCDE12345", bundleID: "test.example.app", rootPublicKey: try SigningKeyFile.create(at: rootKey), metadataBase: "https://me.github.io/updates/stable/",
                           releaseBase: "https://github.com/me/demo/releases/download/", assetPrefix: "Demo-", manualDownloadURL: "https://github.com/me/demo")
        _ = try FeedSigner.authorize(product: "test.example.app", rootKey: rootKey, releasePublicKey: SigningKeyFile.create(at: releaseKey), days: 90, feed: feed)
        archive = try makeArchive("1.2.0", 5)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

    @discardableResult
    private func git(_ arguments: [String], in place: URL? = nil) throws -> String {
        let result = try ReleaseTools.execute(["git", "-C", (place ?? folder.appendingPathComponent("site")).path] + arguments)
        guard result.status == 0 else { throw ReleaseError.tool("git", result.problem) }
        return result.output
    }
    private var pushed: [String] { ((try? git(["ls-tree", "-r", "--name-only", "main"], in: folder.appendingPathComponent("remote.git"))) ?? "").split(separator: "\n").map(String.init) }

    private func makeApp(_ version: String, _ build: UInt64, in place: String, text: String = "program") throws -> URL {
        let app = folder.appendingPathComponent(place + "/Demo.app"), program = app.appendingPathComponent("Contents/MacOS/Demo")
        try FileManager.default.createDirectory(at: program.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: program)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: program.path)
        var info: [String: Any] = ["CFBundleIdentifier": "test.example.app", "CFBundleExecutable": "Demo", "CFBundleShortVersionString": version,
                                   "CFBundleVersion": String(build), "LSMinimumSystemVersion": "14.0"]
        info["VerqodConfiguration"] = try plan.configuration(for: info, entitlements: [:])
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        return app
    }
    private func makeArchive(_ version: String, _ build: UInt64, text: String = "program") throws -> URL {
        let app = try makeApp(version, build, in: "made-" + UUID().uuidString, text: text), file = app.deletingLastPathComponent().appendingPathComponent("Demo-\(version).aar")
        let packed = try UpdatePackager.archive(UpdatePackager.contents(of: app), of: app)
        try UpdatePackager.write(packed.data(maximum: packed.size), to: file)
        return file
    }
    private func sha256(_ path: String) -> String { "sha256:" + sha256Hex((try? Data(contentsOf: URL(fileURLWithPath: path))) ?? Data()) }

    private func publisher(_ change: (inout SealingPlan) -> Void = { _ in }) throws -> ReleasePublisher {
        let world = self.world, feed = self.feed!
        var plan = self.plan!
        change(&plan)
        let tools = ReleaseTools(run: { [self] arguments in
            let line = arguments.joined(separator: " ")
            world.calls.append(line)
            switch arguments[0] {
            case "git": return world.pushFails && arguments.contains("push") ? .init(status: 1, problem: "no network") : try ReleaseTools.execute(arguments)
            case "gh" where arguments[1] == "api": return world.tag ? .init(status: 0) : .init(status: 1, problem: "gh: Not Found (HTTP 404)")
            case "gh":
                let files = arguments.filter { $0.hasPrefix("/") }
                switch arguments[2] {
                case "view":
                    guard let draft = world.draft else { return .init(status: 1, problem: "release not found\n") }
                    let assets = world.assets.map { ["name": $0.key, "digest": $0.value] }
                    return .init(status: 0, output: String(decoding: try JSONSerialization.data(withJSONObject: ["isDraft": draft, "assets": assets]), as: UTF8.self))
                case "create", "upload":
                    if arguments[2] == "create" { XCTAssertTrue(arguments.contains("--draft") && arguments.contains("--verify-tag")); world.draft = true }
                    for file in files { world.assets[URL(fileURLWithPath: file).lastPathComponent] = self.sha256(file) }
                case "edit": world.draft = false
                default: XCTFail(line)
                }
                return .init(status: 0)
            case "xcrun" where arguments[1] == "notarytool" && arguments[2] == "submit": return .init(status: 0, output: #"{"id":"1","status":"\#(world.notary)"}"#)
            case "xcrun" where arguments[2] == "validate": return .init(status: world.stapled ? 0 : 65, problem: "no ticket")
            default: return .init(status: 0)
            }
        }, pack: { app, output in
            let packed = try UpdatePackager.archive(UpdatePackager.contents(of: app), of: app)
            try UpdatePackager.write(packed.data(maximum: packed.size), to: output.appendingPathComponent("Demo-1.2.0.aar"))
            return PackagedUpdate(file: "Demo-1.2.0.aar", version: "1.2.0", build: 5, size: UInt64(packed.size), sha256: packed.sha256, url: "")
        }, published: {
            guard world.visible || world.pauses > 2 else { throw ReleaseError.refused("old files") }
            return try FeedStatus.folder(feed, rootPublicKey: $0.rootPublicKey, warnDays: 0)
        }, pause: { world.pauses += 1 }, confirm: { world.questions.append($0); return world.answer }, say: { world.said.append($0) })
        return try ReleasePublisher(.init(plan: plan, releaseKey: releaseKey, feed: feed, days: 30), tools: tools)
    }
    private func assertRefused(_ text: String, file: StaticString = #filePath, line: UInt = #line, _ body: () async throws -> Void) async {
        do { try await body(); XCTFail("Not refused", file: file, line: line) } catch { XCTAssertTrue("\(error)".contains(text), "\(error)", file: file, line: line) }
    }
    private func assertNothingPublic(file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertNotEqual(world.draft, false, file: file, line: line)
        XCTAssertEqual(pushed, [], file: file, line: line)
        XCTAssertFalse(FileManager.default.fileExists(atPath: feed.appendingPathComponent("manifest.json").path), file: file, line: line)
    }

    func testAYesPublishesTheReleaseAndThenTheFeed() async throws {
        world.visible = false
        let outcome = try await publisher().publish(archive: archive)
        XCTAssertEqual(outcome, .published)
        XCTAssertEqual(world.questions.count, 1)
        XCTAssertEqual(world.draft, false)
        XCTAssertEqual(world.pauses, 3)
        XCTAssertTrue(pushed.contains("stable/manifest.json") && pushed.contains("stable/authorization.json"))
        XCTAssertTrue(pushed.contains { $0.hasPrefix("stable/history/epoch/1/authorization-") })
        XCTAssertFalse(pushed.contains { $0.hasSuffix(".lock") })
        let edit = try XCTUnwrap(world.calls.firstIndex { $0.hasPrefix("gh release edit") }), push = try XCTUnwrap(world.calls.firstIndex { $0.contains(" push ") })
        XCTAssertLessThan(edit, push, "the archive must be there before the feed offers it")
        XCTAssertEqual(try FeedStatus.folder(feed, rootPublicKey: plan.rootPublicKey, warnDays: 0).version, "1.2.0")
    }

    func testWithoutAYesNothingIsPublicAndItCanGoOnLater() async throws {
        world.answer = false
        let first = try await publisher().publish(archive: archive)
        XCTAssertEqual(first, .waiting)
        XCTAssertEqual(world.draft, true)
        assertNothingPublic()
        world.answer = true
        let second = try await publisher().publish(archive: archive)
        XCTAssertEqual(second, .published)
        XCTAssertEqual(world.count("gh release create"), 1)
        XCTAssertEqual(world.count("gh release upload"), 0)
    }

    func testAFailedPushIsContinuedWithoutPublishingOrSigningAgain() async throws {
        world.pushFails = true
        await assertRefused("no network") { _ = try await self.publisher().publish(archive: self.archive) }
        XCTAssertEqual(pushed, [])
        let signed = try Data(contentsOf: feed.appendingPathComponent("manifest.json"))
        world.pushFails = false
        let outcome = try await publisher().publish(archive: archive)
        XCTAssertEqual(outcome, .published)
        XCTAssertEqual(try Data(contentsOf: feed.appendingPathComponent("manifest.json")), signed)
        XCTAssertEqual(world.count("gh release edit"), 1)
        XCTAssertTrue(pushed.contains("stable/manifest.json"))
    }

    func testItStopsBeforeTheQuestion() async throws {
        world.tag = false
        await assertRefused("no tag v1.2.0") { _ = try await self.publisher().publish(archive: self.archive) }
        world.tag = true; world.stapled = false
        await assertRefused("no ticket") { _ = try await self.publisher().publish(archive: self.archive) }
        world.stapled = true
        await assertRefused("another plan") { _ = try await self.publisher { $0.metadataBase = "https://other.example/" }.publish(archive: self.archive) }
        // A key that the authorization does not name shows in the rehearsal.
        let other = folder.appendingPathComponent("other"); _ = try SigningKeyFile.create(at: other)
        let right = releaseKey; releaseKey = other
        await assertRefused("not the one") { _ = try await self.publisher().publish(archive: self.archive) }
        releaseKey = right
        XCTAssertNil(world.draft)
        assertNothingPublic()
        world.draft = false; world.assets = ["Demo-1.2.0.aar": "sha256:00"]
        await assertRefused("already published") { _ = try await self.publisher().publish(archive: self.archive) }
        XCTAssertEqual(world.questions, [])
    }

    func testTheFeedFolderMustMatchGitHub() async throws {
        let note = folder.appendingPathComponent("site/note.txt")
        try Data("mine".utf8).write(to: note)
        await assertRefused("note.txt") { _ = try await self.publisher().publish(archive: self.archive) }
        try FileManager.default.removeItem(at: note)
        try git(["clone", "-q", "remote.git", "second"], in: folder)
        let second = folder.appendingPathComponent("second")
        try git(["-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "newer"], in: second)
        try git(["push", "-q"], in: second)
        await assertRefused("git pull") { _ = try await self.publisher().publish(archive: self.archive) }
        XCTAssertEqual(world.questions, [])
    }

    func testAChangedArchiveReplacesOnlyADraft() async throws {
        world.answer = false
        _ = try await publisher().publish(archive: archive)
        let changed = try makeArchive("1.2.0", 5, text: "fixed program")
        _ = try await publisher().publish(archive: changed)
        XCTAssertEqual(world.count("gh release upload"), 1)
        XCTAssertEqual(world.assets["Demo-1.2.0.aar"], sha256(changed.path))
    }

    private func prepare(_ app: URL, seal: @escaping (URL, URL) throws -> Void = { try FileManager.default.copyItem(at: $0, to: $1) }) throws -> URL {
        var publisher = try publisher()
        publisher.seal = { app, _, _, output in try seal(app, output) }
        return try publisher.prepare(app: app, .init(helper: folder, signing: .init(identity: "-", keychain: nil, helperProfile: folder, entitlements: nil),
                                                     notaryProfile: "notary", output: folder.appendingPathComponent("out")))
    }

    func testPreparingMakesTheArchiveAndCleansUpAfterAFailure() async throws {
        let app = try makeApp("1.2.0", 5, in: "built"), output = folder.appendingPathComponent("out/1.2.0")
        world.notary = "Invalid"
        await assertRefused("Invalid") { _ = try self.prepare(app) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
        world.notary = "Accepted"
        let made = try prepare(app)
        XCTAssertEqual(made.path, output.appendingPathComponent("Demo-1.2.0.aar").path)
        let staple = try XCTUnwrap(world.calls.lastIndex { $0.hasPrefix("xcrun stapler staple") }), zip = try XCTUnwrap(world.calls.lastIndex { $0.hasSuffix("Demo-1.2.0.zip") })
        XCTAssertLessThan(staple, zip, "the download must carry Apple's ticket")
        await assertRefused("Give that file") { _ = try self.prepare(app) }
        let outcome = try await publisher().publish(archive: made)
        XCTAssertEqual(outcome, .published)
    }

    func testPreparingRefusesEarlyWhatCannotBePublished() async throws {
        let app = try makeApp("1.2.0", 5, in: "built"), never: (URL, URL) throws -> Void = { _, _ in XCTFail("signed too early") }
        world.draft = false
        await assertRefused("already published") { _ = try self.prepare(app, seal: never) }
        world.draft = nil
        _ = try await publisher().publish(archive: archive)
        world.draft = nil
        await assertRefused("already offers version 1.2.0") { _ = try self.prepare(app, seal: never) }
        XCTAssertThrowsError(try publisher { $0.releaseBase = "https://archives.example/" })
    }

    func testTheCertificateIsChosenOnlyWhenThereIsOne() throws {
        func choose(_ lines: String) throws -> String {
            var tools = try publisher().tools
            tools.run = { _ in .init(status: 0, output: lines) }
            return try ReleasePublisher.identity(team: "ABCDE12345", keychain: nil, tools: tools)
        }
        let mine = "  1) AAAA \"Developer ID Application: Me (ABCDE12345)\"\n", other = "  2) BBBB \"Developer ID Application: You (ZZZZZ12345)\"\n  3) CCCC \"Apple Development: Me (ABCDE12345)\"\n"
        XCTAssertEqual(try choose(mine + other + "     3 valid identities found\n"), "AAAA")
        XCTAssertThrowsError(try choose(other))
        XCTAssertThrowsError(try choose(mine + "  4) DDDD \"Developer ID Application: Me (ABCDE12345)\"\n"))
    }
}
