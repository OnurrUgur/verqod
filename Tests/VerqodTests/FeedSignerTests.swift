import XCTest
import CryptoKit
@testable import Verqod

/// Temporary keys and a synthetic app only.
final class FeedSignerTests: XCTestCase {
    private var folder: URL!, feed: URL!, rootKey: URL!, releaseKey: URL!
    private var rootPublic = "", releasePublic = ""
    private let start = Date(timeIntervalSince1970: 1_800_000_000)
    private let product = "test.example.app"

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("feed-" + UUID().uuidString)
        feed = folder.appendingPathComponent("feed")
        rootKey = folder.appendingPathComponent("root"); releaseKey = folder.appendingPathComponent("release")
        try FileManager.default.createDirectory(at: feed, withIntermediateDirectories: true)
        rootPublic = try SigningKeyFile.create(at: rootKey)
        releasePublic = try SigningKeyFile.create(at: releaseKey)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

    private func after(_ days: Double) -> Date { start.addingTimeInterval(days * 86400) }
    @discardableResult
    private func authorize(_ key: String? = nil, root: URL? = nil, days: Int = 90, count: UInt64 = 1000, now: Date? = nil) throws -> FeedSigner.Signed {
        try FeedSigner.authorize(product: product, rootKey: root ?? rootKey, releasePublicKey: key ?? releasePublic, days: days, count: count,
                                 feed: feed, now: now ?? start)
    }
    private func app(_ version: String = "1.0.0", _ build: UInt64 = 2, minimumEpoch: UInt64 = 1) -> FeedSigner.SealedApp {
        .init(product: product, version: version, minimumOS: "14.0.0", releaseBase: "https://archives.example/", assetPrefix: "Demo-", build: build,
              minimumEpoch: minimumEpoch, minimumSequence: 1, rootPublicKey: Data(base64Encoded: rootPublic)!,
              terms: try! .init(["RootPublicKey": rootPublic, "ReleaseBase": "https://archives.example/", "AssetPrefix": "Demo-",
                                 "MinimumEpoch": minimumEpoch, "MinimumSequence": UInt64(1), "MinimumLaunchableBuild": UInt64(0)]))
    }
    @discardableResult
    private func sign(_ text: String = "one", _ app: FeedSigner.SealedApp? = nil, key: URL? = nil, days: Int = 30, now: Date? = nil) throws -> FeedSigner.Signed {
        try FeedSigner.sign(file: .copy(of: Data(text.utf8)), app: app ?? self.app(), releaseKey: key ?? releaseKey, days: days, feed: feed, now: now ?? start)
    }
    /// What an installed app decides about the two current files.
    private func check(installed: String, _ build: UInt64, now: Date) throws -> UpdateAvailability {
        let time = Int64(now.timeIntervalSince1970)
        let authority = try RootKeyAuthority(product: product, rootPublicKey: Data(base64Encoded: rootPublic)!, minimumEpoch: 1, minimumSequence: 1)
        let grant = try authority.verify(envelope: Data(contentsOf: feed.appendingPathComponent("authorization.json")), now: time, previous: nil)
        return try grant.verifyRelease(envelope: Data(contentsOf: feed.appendingPathComponent("manifest.json")), now: time, checkpoint: .firstUse) {
            try UpdatePolicy(product: self.product, channel: "stable", officialBuild: true, publicKey: $0, installedVersion: installed, installedBuild: build,
                             runningOS: "15.0.0", releaseBase: "https://archives.example/", assetPrefix: "Demo-", assetExtension: "aar",
                             minimumSequence: $1, checkpoint: $2)
        }
    }

    func testKeyFilesArePrivateNeverReplacedAndNeverInARepository() throws {
        let mode = try FileManager.default.attributesOfItem(atPath: rootKey.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        XCTAssertEqual(try SigningKeyFile.publicKey(of: rootKey), rootPublic)
        let before = try Data(contentsOf: rootKey)
        XCTAssertThrowsError(try SigningKeyFile.create(at: rootKey)) { XCTAssertEqual($0 as? FeedError, .keyFileExists) }
        XCTAssertEqual(try Data(contentsOf: rootKey), before)
        let nested = folder.appendingPathComponent("repo/keys")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: folder.appendingPathComponent("repo/.git"), withIntermediateDirectories: false)
        XCTAssertThrowsError(try SigningKeyFile.create(at: nested.appendingPathComponent("key"))) { XCTAssertEqual($0 as? FeedError, .keyInsideRepository) }
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: rootKey.path)
        XCTAssertThrowsError(try authorize()) { XCTAssertEqual($0 as? FeedError, .keyFileUnsafe) }
    }

    func testInstalledAppAcceptsTheSignedFeed() throws {
        XCTAssertEqual(try authorize().epoch, 1)
        XCTAssertEqual(try sign().sequence, 1)
        guard case .available(let release) = try check(installed: "0.9.0", 1, now: start) else { return XCTFail("Not offered") }
        XCTAssertEqual(release.manifest.assetURL, "https://archives.example/v1.0.0/Demo-1.0.0.aar")
        guard case .upToDate = try check(installed: "1.0.0", 2, now: start) else { return XCTFail("Not up to date") }
    }

    func testRenewalKeepsTheReleaseAndRaisesTheSequence() throws {
        try authorize()
        try sign()
        XCTAssertThrowsError(try check(installed: "0.9.0", 1, now: after(31)))
        XCTAssertEqual(try sign(now: after(20)).sequence, 2)
        guard case .available = try check(installed: "0.9.0", 1, now: after(31)) else { return XCTFail("Renewal not accepted") }
        // Never longer than the authorization itself.
        try sign(now: after(80))
        guard case .available = try check(installed: "0.9.0", 1, now: after(89)) else { return XCTFail("Not offered") }
        XCTAssertThrowsError(try sign(now: after(91)))
    }

    func testRenewalNeedsNoArchiveAndKeepsEveryLimit() throws {
        XCTAssertThrowsError(try FeedSigner.renew(releaseKey: releaseKey, days: 30, feed: feed, now: start))
        try authorize()
        XCTAssertThrowsError(try FeedSigner.renew(releaseKey: releaseKey, days: 30, feed: feed, now: start))
        try sign()
        let first = try JSONDecoder().decode(SignedEnvelope.self, from: Data(contentsOf: feed.appendingPathComponent("manifest.json"))).payload
        XCTAssertEqual(try FeedSigner.renew(releaseKey: releaseKey, days: 30, feed: feed, now: after(25)).sequence, 2)
        guard case .available(let release) = try check(installed: "0.9.0", 1, now: after(50)) else { return XCTFail("Not offered") }
        let old = try JSONDecoder().decode(ReleaseManifest.self, from: first)
        XCTAssertEqual([release.manifest.version, release.manifest.sha256, release.manifest.assetURL, release.manifest.minimumOS], [old.version, old.sha256, old.assetURL, old.minimumOS])
        XCTAssertEqual(release.manifest.build, old.build); XCTAssertEqual(release.manifest.assetSize, old.assetSize)
        // Not longer than the authorization, not without one, and not with another key.
        XCTAssertEqual(try FeedSigner.renew(releaseKey: releaseKey, days: 30, feed: feed, now: after(80)).sequence, 3)
        XCTAssertThrowsError(try check(installed: "0.9.0", 1, now: after(90)))
        XCTAssertThrowsError(try FeedSigner.renew(releaseKey: releaseKey, days: 30, feed: feed, now: after(91)))
        XCTAssertThrowsError(try FeedSigner.renew(releaseKey: rootKey, days: 30, feed: feed, now: after(81))) { XCTAssertEqual($0 as? FeedError, .wrongOnlineKey) }
        XCTAssertThrowsError(try FeedSigner.renew(releaseKey: releaseKey, days: 31, feed: feed, now: after(81)))
    }

    func testStatusWarnsBeforeSomethingEnds() throws {
        func status(_ day: Double, warn: Int = 10, root: String? = nil) throws -> FeedStatus {
            try FeedStatus.folder(feed, rootPublicKey: root ?? rootPublic, warnDays: warn, now: after(day))
        }
        XCTAssertThrowsError(try status(0))
        try authorize(); try sign()
        var current = try status(0)
        XCTAssertEqual(current.problems, []); XCTAssertEqual(current.version, "1.0.0"); XCTAssertEqual(current.manifestsLeft, 999)
        XCTAssertEqual(try status(19).problems, [])
        XCTAssertEqual(try status(21).problems.count, 1); XCTAssertEqual(try status(21, warn: 5).problems, [])
        XCTAssertTrue(try XCTUnwrap(status(31).problems.first).contains("ended"))
        _ = try FeedSigner.renew(releaseKey: releaseKey, days: 30, feed: feed, now: after(60))
        XCTAssertEqual(try status(60).problems, [])
        XCTAssertEqual(try status(82).problems.count, 2, "both end on day 90")
        // Few manifests left, and files that the key did not sign.
        try authorize(count: 5, now: after(61)); try sign(now: after(61))
        current = try status(61)
        XCTAssertEqual(current.manifestsLeft, 4); XCTAssertEqual(current.problems.count, 1)
        XCTAssertThrowsError(try status(61, root: releasePublic))
        try Data("{}".utf8).write(to: feed.appendingPathComponent("manifest.json"))
        XCTAssertThrowsError(try status(61))
    }

    func testAPublishedVersionNeverChangesOrGoesBack() throws {
        try authorize()
        try sign()
        XCTAssertThrowsError(try sign("other"))
        XCTAssertThrowsError(try sign("other", app("1.0.1", 2)))
        XCTAssertThrowsError(try sign("other", app("1.0.0", 3)))
        XCTAssertThrowsError(try sign("other", app("0.9.0", 3)))
        XCTAssertThrowsError(try sign("other", app("1.1.0", 1)))
        XCTAssertEqual(try sign("two", app("1.1.0", 3)).sequence, 2)
        XCTAssertThrowsError(try sign())
    }

    func testANewAuthorizationStartsAboveTheOldRange() throws {
        XCTAssertEqual(try authorize(count: 2).sequence, 1)
        try sign(); try sign()
        XCTAssertThrowsError(try sign(), "The range is used up")
        let next = folder.appendingPathComponent("release2"), nextPublic = try SigningKeyFile.create(at: next)
        let second = try authorize(nextPublic, now: after(1))
        XCTAssertEqual(second.epoch, 2); XCTAssertEqual(second.sequence, 3)
        XCTAssertThrowsError(try sign(now: after(1))) { XCTAssertEqual($0 as? FeedError, .wrongOnlineKey) }
        XCTAssertEqual(try sign(key: next, now: after(1)).sequence, 3)
    }

    func testLosingFilesDoesNotRestartTheNumbering() throws {
        try authorize(); try sign(); try sign()
        for name in ["authorization.json", "manifest.json"] { try FileManager.default.removeItem(at: feed.appendingPathComponent(name)) }
        XCTAssertEqual(try sign().sequence, 3)
        guard case .available = try check(installed: "0.9.0", 1, now: start) else { return XCTFail("Not offered") }
        XCTAssertEqual(try authorize().epoch, 2)
        XCTAssertEqual(try sign().sequence, 1001)
        // Manifests missing from history, then all of history.
        let epoch = feed.appendingPathComponent("history/epoch/2")
        for name in try FileManager.default.contentsOfDirectory(atPath: epoch.path) where name.hasPrefix("manifest-") { try FileManager.default.removeItem(at: epoch.appendingPathComponent(name)) }
        XCTAssertThrowsError(try sign()) { XCTAssertEqual($0 as? FeedError, .feedUnreadable("history")) }
        try FileManager.default.removeItem(at: feed.appendingPathComponent("history"))
        XCTAssertThrowsError(try authorize()) { XCTAssertEqual($0 as? FeedError, .feedUnreadable("history")) }
        XCTAssertThrowsError(try sign()) { XCTAssertEqual($0 as? FeedError, .feedUnreadable("history")) }
    }

    func testANewAuthorizationDoesNotBreakTheFeedBeforeTheNextSignature() throws {
        try authorize(); try sign()
        try authorize(now: after(1))
        guard case .available = try check(installed: "0.9.0", 1, now: after(1)) else { return XCTFail("Feed broken") }
        try sign(now: after(1))
        guard case .available = try check(installed: "0.9.0", 1, now: after(1)) else { return XCTFail("Not offered") }
    }

    func testValuesInstalledAppsRefuseToChangeAreFixed() throws {
        let config: [String: Any] = ["TeamID": "A", "HostExecutable": "Demo", "HostEntitlements": ["a": true], "HelperIdentifier": "h", "RootPublicKey": "k",
                                     "ReleaseBase": "https://a.example/", "AssetPrefix": "p", "MetadataOrigin": "https://m.example", "AuthorizationURL": "x",
                                     "ManifestURL": "y", "AssetRedirectHosts": ["b", "a"], "MinimumEpoch": UInt64(2), "MinimumSequence": UInt64(2), "MinimumLaunchableBuild": UInt64(2)]
        func release(_ changes: [String: Any], _ version: String = "1.1.0", _ build: UInt64 = 3) throws -> FeedSigner.SealedApp {
            var value = app(version, build)
            value.terms = try .init(config.merging(changes) { $1 })
            return value
        }
        try authorize()
        try sign("one", release([:], "1.0.0", 2))
        for (key, value) in [("ReleaseBase", "https://b.example/"), ("AssetPrefix", "q"), ("ManifestURL", "z"), ("AssetRedirectHosts", ["a"]), ("HelperIdentifier", "i"),
                             ("HostEntitlements", ["a": false]), ("MinimumEpoch", UInt64(1)), ("MinimumLaunchableBuild", UInt64(1))] as [(String, Any)] {
            XCTAssertThrowsError(try sign("two", release([key: value])), key) { XCTAssertTrue("\($0)".contains(key), "\($0)") }
        }
        XCTAssertEqual(try sign("two", release(["AssetRedirectHosts": ["a", "b"], "MinimumEpoch": UInt64(3)])).sequence, 2)
    }

    func testWrongKeysAndTamperedFilesAreRefused() throws {
        XCTAssertThrowsError(try authorize(rootPublic)) { XCTAssertEqual($0 as? FeedError, .sameKeyForBothRoles) }
        XCTAssertThrowsError(try authorize("not a key"))
        XCTAssertThrowsError(try authorize(days: 91))
        XCTAssertThrowsError(try sign()) { XCTAssertEqual($0 as? FeedError, .noAuthorization) }
        try authorize()
        XCTAssertThrowsError(try authorize(root: releaseKey, now: after(1)))
        XCTAssertThrowsError(try sign(key: rootKey)) { XCTAssertEqual($0 as? FeedError, .wrongOnlineKey) }
        XCTAssertThrowsError(try sign(days: 31))
        XCTAssertThrowsError(try sign("one", app(minimumEpoch: 2)))
        let folder = feed.appendingPathComponent("history/epoch/1")
        let file = folder.appendingPathComponent(try XCTUnwrap(FileManager.default.contentsOfDirectory(atPath: folder.path).first))
        var bytes = try Data(contentsOf: file)
        bytes[bytes.count / 2] ^= 1
        try bytes.write(to: file)
        XCTAssertThrowsError(try sign())
    }

    func testMinimumSystemVersionIsWrittenWithThreeNumbers() {
        XCTAssertEqual(FeedSigner.minimumOS("14"), "14.0.0")
        XCTAssertEqual(FeedSigner.minimumOS("14.4"), "14.4.0")
        XCTAssertEqual(FeedSigner.minimumOS("14.4.1"), "14.4.1")
        for bad in [nil, "", "14.", "14.0.0.0", "x"] { XCTAssertNil(FeedSigner.minimumOS(bad)) }
    }

    /// Opt-in: a signed app that is known to update with Verqod. Its root key is
    /// not available here, so the archive is read and the wrong root is refused.
    func testActualSignedArchiveIsReadAndAForeignFeedRefused() throws {
        guard let path = ProcessInfo.processInfo.environment["VERQOD_TEST_DOCTOR_APP"] else { throw XCTSkip("No signed app configured") }
        let update = try UpdatePackager.pack(app: URL(fileURLWithPath: path), into: folder, ownLoader: true)
        let sealed = try FeedSigner.sealedApp(in: .copy(of: folder.appendingPathComponent(update.file), maximum: Int(update.size)))
        XCTAssertEqual(sealed.version, update.version); XCTAssertEqual(sealed.build, update.build)
        _ = try FeedSigner.authorize(product: sealed.product, rootKey: rootKey, releasePublicKey: releasePublic, days: 1, feed: feed)
        XCTAssertThrowsError(try FeedSigner.sign(archive: folder.appendingPathComponent(update.file), releaseKey: releaseKey, days: 1, feed: feed))
    }
}
