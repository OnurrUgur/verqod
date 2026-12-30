import XCTest
import CryptoKit
@testable import Verqod

final class ManifestTests: XCTestCase {
    // Synthetic, ephemeral signing key only. Never store or print a real key.
    private let key = Curve25519.Signing.PrivateKey()
    private let now: Int64 = 1_800_000_000
    private func policy(publicKey: Data? = nil, official: Bool = true, checkpoint: ManifestCheckpoint? = nil, minimumSequence: UInt64 = 1) throws -> UpdatePolicy {
        try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: official,
                         publicKey: publicKey ?? key.publicKey.rawRepresentation,
                         installedVersion: "0.5.0", installedBuild: 5, runningOS: "14.4.0",
                         releaseBase: "https://github.com/example/product/releases/download/", assetPrefix: "Example-", maximumArchiveSize: 64 * 1024 * 1024, minimumSequence: minimumSequence, checkpoint: checkpoint.map { .loaded($0) } ?? .firstUse)
    }
    private func manifest(version: String = "0.6.0", build: UInt64 = 6, sequence: UInt64 = 10, product: String = "test.example.app", channel: String = "stable", issuedAt: Int64? = nil, expiresAt: Int64? = nil, minimumOS: String = "14.0.0", url: String? = nil, size: UInt64 = 3, sha: String = String(repeating: "a", count: 64)) -> ReleaseManifest {
        ReleaseManifest(schema: 1, product: product, channel: channel, version: version, build: build, sequence: sequence,
                        issuedAt: issuedAt ?? now - 60, expiresAt: expiresAt ?? now + 3600, minimumOS: minimumOS,
                        assetURL: url ?? "https://github.com/example/product/releases/download/v\(version)/Example-\(version).aar", assetSize: size, sha256: sha)
    }
    private func verify(_ m: ReleaseManifest, _ p: UpdatePolicy? = nil) throws -> UpdateAvailability {
        let bytes = try m.canonicalBytes()
        let envelope = SignedEnvelope(keyID: SHA256.hash(data: key.publicKey.rawRepresentation).map { String(format: "%02x", $0) }.joined(), payload: bytes, signature: try key.signature(for: ReleaseManifest.signingBytes(bytes)))
        return try (p ?? policy()).verify(envelope: envelope.canonicalBytes(), now: now)
    }
    func testAuthenticManifestOffersNewerVersion() throws {
        guard case .available(let release) = try verify(manifest()) else { return XCTFail("Expected verified release") }
        XCTAssertEqual(release.manifest.version, "0.6.0")
    }
    func testTamperedBytesFailEvenIfValidJSON() throws {
        let bytes = try manifest().canonicalBytes()
        let altered = try manifest(build: 7).canonicalBytes()
        XCTAssertThrowsError(try policy().verify(payload: altered, signature: key.signature(for: ReleaseManifest.signingBytes(bytes)), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidSignature) }
    }
    func testDifferentSigningKeyFails() throws {
        let p = try policy(publicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
        let bytes = try manifest().canonicalBytes()
        let envelope = SignedEnvelope(keyID: p.keyID, payload: bytes, signature: try key.signature(for: ReleaseManifest.signingBytes(bytes)))
        XCTAssertThrowsError(try p.verify(envelope: envelope.canonicalBytes(), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidSignature) }
    }
    func testSourceBuildIsDisabledBeforeParsing() throws {
        let p = try policy(official: false)
        XCTAssertThrowsError(try p.verify(payload: Data(), signature: Data(), now: now)) { XCTAssertEqual($0 as? UpdateError, .unsupportedBuild) }
    }
    func testVersionComparisonNumeric() throws {
        XCTAssertTrue(try StableVersion("0.10.0") > StableVersion("0.9.9"))
        XCTAssertTrue(try StableVersion("1.0.0") > StableVersion("0.999.999"))
    }
    func testRejectsNonCanonicalVersions() throws {
        for version in ["v0.6.0", "0.06.0", "0.6", "0.6.0-rc.1", "0.6.0+build", "0.٦.0", "0.6.0 ", "18446744073709551616.0.0"] {
            XCTAssertThrowsError(try StableVersion(version), version)
        }
    }
    func testSameVersionAndBuildMeansUpToDate() throws {
        guard case .upToDate = try verify(manifest(version: "0.5.0", build: 5)) else { return XCTFail("Expected up to date") }
    }
    func testDowngradeAndInconsistentBuildRejected() throws {
        for item in [manifest(version: "0.4.0", build: 6), manifest(version: "0.6.0", build: 5), manifest(version: "0.5.0", build: 7)] {
            guard case .noInstallableUpdate(let checkpoint) = try verify(item) else { return XCTFail("Must never offer downgrade/mismatched build") }; XCTAssertEqual(checkpoint.sequence, 10)
        }
    }
    func testWrongProductOrChannelRejected() throws {
        for item in [manifest(product: "other"), manifest(channel: "beta")] { XCTAssertThrowsError(try verify(item)) { XCTAssertEqual($0 as? UpdateError, .wrongProductOrChannel) } }
    }
    func testExpiredFutureAndOverlongValidityRejected() throws {
        for item in [manifest(expiresAt: now), manifest(issuedAt: now + 301), manifest(expiresAt: now + 31 * 86400)] { XCTAssertThrowsError(try verify(item)) { XCTAssertEqual($0 as? UpdateError, .invalidValidity) } }
    }
    func testIncompatibleOSRejected() throws {
        guard case .requiresNewerOS(let minimum, let checkpoint) = try verify(manifest(minimumOS: "15.0.0")) else { return XCTFail("Expected authenticated incompatible release") }
        XCTAssertEqual(minimum, "15.0.0")
        XCTAssertEqual(checkpoint.sequence, 10)
    }
    func testOnlyExpectedAssetURLAccepted() throws {
        for url in ["http://github.com/example/product/releases/download/v0.6.0/Example-0.6.0.aar", "https://evil.example/Example-0.6.0.aar", "https://github.com/example/product/releases/download/v0.6.0/Example-0.6.0.aar?x=1", "https://github.com/example/product/releases/download/v0.6.0/../v0.5.0/Example-0.5.0.aar", "https://github.com@example.org/example/product/releases/download/v0.6.0/Example-0.6.0.aar"] { XCTAssertThrowsError(try verify(manifest(url: url))) { XCTAssertEqual($0 as? UpdateError, .invalidAsset) } }
    }
    func testRejectsInvalidSizeAndDigest() throws {
        for item in [manifest(size: 0), manifest(size: 64 * 1024 * 1024 + 1), manifest(sha: "aaa"), manifest(sha: String(repeating: "G", count: 64))] { XCTAssertThrowsError(try verify(item)) { XCTAssertEqual($0 as? UpdateError, .invalidAsset) } }
    }
    func testSignedNonCanonicalOrUnexpectedJSONRejected() throws {
        let good = try manifest().canonicalBytes()
        let padded = good + Data("\n".utf8)
        XCTAssertThrowsError(try policy().verify(payload: padded, signature: key.signature(for: ReleaseManifest.signingBytes(padded)), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidManifest) }
        let extra = Data((String(decoding: good, as: UTF8.self).dropLast() + ",\"unexpected\":true}").utf8)
        XCTAssertThrowsError(try policy().verify(payload: extra, signature: key.signature(for: ReleaseManifest.signingBytes(extra)), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidManifest) }
    }
    func testManifestSizeBoundIsAppliedBeforeVerification() throws {
        XCTAssertThrowsError(try policy().verify(payload: Data(repeating: 0, count: 65537), signature: Data(), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidManifest) }
    }

    func testDomainSeparationRejectsRawSignature() throws {
        let bytes = try manifest().canonicalBytes()
        XCTAssertThrowsError(try policy().verify(payload: bytes, signature: key.signature(for: bytes), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidSignature) }
    }
    func testEnvelopeWrongKeyIDRejected() throws {
        let bytes = try manifest().canonicalBytes()
        let envelope = SignedEnvelope(keyID: String(repeating: "0", count: 64), payload: bytes, signature: try key.signature(for: ReleaseManifest.signingBytes(bytes)))
        XCTAssertThrowsError(try policy().verify(envelope: envelope.canonicalBytes(), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidSignature) }
    }
    func testSignedDuplicateJSONKeyRejected() throws {
        let good = try manifest().canonicalBytes()
        let duplicate = Data((String(decoding: good, as: UTF8.self).dropLast() + ",\"sequence\":10}").utf8)
        XCTAssertThrowsError(try policy().verify(payload: duplicate, signature: key.signature(for: ReleaseManifest.signingBytes(duplicate)), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidManifest) }
    }
    func testCheckpointRejectsOlderSequenceAndSameSequenceDifferentContent() throws {
        guard case .available(let release) = try verify(manifest()) else { return XCTFail("Expected verified release") }
        let checkpoint = release.checkpoint
        let p = try policy(checkpoint: checkpoint)
        XCTAssertThrowsError(try verify(manifest(sequence: 9), p)) { XCTAssertEqual($0 as? UpdateError, .replayedManifest) }
        XCTAssertThrowsError(try verify(manifest(build: 7), p)) { XCTAssertEqual($0 as? UpdateError, .replayedManifest) }
        guard case .available = try verify(manifest(sequence: 11), p) else { return XCTFail("Expected refreshed release") }
        guard case .available = try verify(manifest(), p) else { return XCTFail("Expected exact retry") }
    }

    func testCanonicallyEquivalentNonASCIIURLRejected() throws {
        let base = "https://github.com/example/product/releases/download/"
        let p = try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
                                 publicKey: key.publicKey.rawRepresentation, installedVersion: "0.5.0", installedBuild: 5,
                                 runningOS: "14.4.0", releaseBase: base, assetPrefix: "Keynod-", minimumSequence: 1, checkpoint: .firstUse)
        let m = manifest(url: base + "v0.6.0/\u{212A}eynod-0.6.0.aar")
        XCTAssertThrowsError(try verify(m, p)) { XCTAssertEqual($0 as? UpdateError, .invalidAsset) }
    }
    func testCanonicallyEquivalentNonASCIIProductRejected() throws {
        let p = try UpdatePolicy(product: "test.example.Keynod", channel: "stable", officialBuild: true,
                                 publicKey: key.publicKey.rawRepresentation, installedVersion: "0.5.0", installedBuild: 5,
                                 runningOS: "14.4.0", releaseBase: "https://github.com/example/product/releases/download/", assetPrefix: "Example-", minimumSequence: 1, checkpoint: .firstUse)
        XCTAssertThrowsError(try verify(manifest(product: "test.example.\u{212A}eynod"), p)) { XCTAssertEqual($0 as? UpdateError, .wrongProductOrChannel) }
    }
    func testZeroSignedSequenceIsInvalidManifest() throws {
        XCTAssertThrowsError(try verify(manifest(sequence: 0))) { XCTAssertEqual($0 as? UpdateError, .invalidManifest) }
    }
    func testEnvelopeBoundsAndCanonicalForm() throws {
        let p = try policy()
        let payload = try manifest().canonicalBytes()
        let signature = try key.signature(for: ReleaseManifest.signingBytes(payload))
        let e = SignedEnvelope(keyID: p.keyID, payload: payload, signature: signature)
        let good = try e.canonicalBytes()
        let raw = String(decoding: good, as: UTF8.self)
        let invalid = [good + Data([10]), Data((raw.dropLast() + ",\"schema\":1}").utf8), Data((raw.dropLast() + ",\"unexpected\":true}").utf8), Data(repeating: 0, count: 96 * 1024 + 1), try SignedEnvelope(schema: 2, keyID: p.keyID, payload: payload, signature: signature).canonicalBytes()]
        for input in invalid { XCTAssertThrowsError(try p.verify(envelope: input, now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidManifest) } }
        for sig in [Data(signature.dropLast()), signature + Data([0])] {
            let bad = SignedEnvelope(keyID: p.keyID, payload: payload, signature: sig)
            XCTAssertThrowsError(try p.verify(envelope: bad.canonicalBytes(), now: now)) { XCTAssertEqual($0 as? UpdateError, .invalidSignature) }
        }
    }
    func testTimingAndSizeBoundariesAccepted() throws {
        guard case .available = try verify(manifest(issuedAt: now + 300, expiresAt: now + 300 + 30 * 86400, size: 64 * 1024 * 1024)) else { return XCTFail("Expected valid upper bound") }
    }

    func testAssetAndDowngradeValidatedBeforeOSAvailability() throws {
        guard case .noInstallableUpdate = try verify(manifest(version: "0.4.0", build: 6, minimumOS: "15.0.0")) else { return XCTFail("Must not offer downgrade") }
        XCTAssertThrowsError(try verify(manifest(minimumOS: "15.0.0", url: "https://evil.example/a.aar"))) { XCTAssertEqual($0 as? UpdateError, .invalidAsset) }
    }
    func testMinimumSequenceAppliesToFreshInstall() throws {
        XCTAssertThrowsError(try verify(manifest(sequence: 9), policy(minimumSequence: 10))) { XCTAssertEqual($0 as? UpdateError, .replayedManifest) }
        guard case .available = try verify(manifest(sequence: 10), policy(minimumSequence: 10)) else { return XCTFail("Expected release") }
    }
    func testDisabledFactoryHasNoReleaseConfiguration() throws {
        let p = UpdatePolicy.disabled
        XCTAssertFalse(p.canCheck)
        XCTAssertThrowsError(try p.verify(envelope: Data(), now: now)) { XCTAssertEqual($0 as? UpdateError, .unsupportedBuild) }
    }
    func testUnavailableCheckpointFailsClosed() throws {
        XCTAssertThrowsError(try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
            publicKey: key.publicKey.rawRepresentation, installedVersion: "0.5.0", installedBuild: 5, runningOS: "14.4.0",
            releaseBase: "https://github.com/example/product/releases/download/", assetPrefix: "Example-", minimumSequence: 1, checkpoint: .unavailable)) { XCTAssertEqual($0 as? UpdateError, .checkpointUnavailable) }
    }
    func testMalformedHostConfigRejected() throws {
        for product in [".", "..", "a..b", "a_b"] {
            XCTAssertThrowsError(try UpdatePolicy(product: product, channel: "stable", officialBuild: true, publicKey: key.publicKey.rawRepresentation,
                installedVersion: "0.5.0", installedBuild: 5, runningOS: "14.4.0", releaseBase: "https://github.com/example/product/releases/download/",
                assetPrefix: "Example-", minimumSequence: 1, checkpoint: .firstUse)) { XCTAssertEqual($0 as? UpdateError, .invalidConfiguration) }
        }
        XCTAssertThrowsError(try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true, publicKey: key.publicKey.rawRepresentation,
            installedVersion: "0.5", installedBuild: 5, runningOS: "14.4.0", releaseBase: "https://github.com/example/product/releases/download/",
            assetPrefix: "Example-", minimumSequence: 1, checkpoint: .firstUse)) { XCTAssertEqual($0 as? UpdateError, .invalidConfiguration) }
    }
    func testCheckpointCannotBeUsedWithDifferentProductOrKey() throws {
        guard case .available(let release) = try verify(manifest()) else { return XCTFail("Expected release") }
        XCTAssertThrowsError(try policy(publicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation, checkpoint: release.checkpoint)) { XCTAssertEqual($0 as? UpdateError, .invalidConfiguration) }
        XCTAssertThrowsError(try UpdatePolicy(product: "other.example.app", channel: "stable", officialBuild: true, publicKey: key.publicKey.rawRepresentation,
            installedVersion: "0.5.0", installedBuild: 5, runningOS: "14.4.0", releaseBase: "https://github.com/example/product/releases/download/",
            assetPrefix: "Example-", minimumSequence: 1, checkpoint: .loaded(release.checkpoint))) { XCTAssertEqual($0 as? UpdateError, .invalidConfiguration) }
    }
    func testExtremeClockFailsClosed() throws {
        let payload = try manifest().canonicalBytes()
        let sig = try key.signature(for: ReleaseManifest.signingBytes(payload))
        for time in [Int64.min, Int64.max] { XCTAssertThrowsError(try policy().verify(payload: payload, signature: sig, now: time)) { XCTAssertEqual($0 as? UpdateError, .invalidValidity) } }
    }
    func testAuthenticatedWithdrawalAdvancesCheckpointAndBlocksReplay() throws {
        guard case .noInstallableUpdate(let checkpoint) = try verify(manifest(version: "0.4.0", build: 4, sequence: 11)) else { return XCTFail("Expected authenticated withdrawal") }
        XCTAssertThrowsError(try verify(manifest(sequence: 10), policy(checkpoint: checkpoint))) { XCTAssertEqual($0 as? UpdateError, .replayedManifest) }
    }

    func testNonCanonicalOriginAndPathHostRejected() throws {
        for host in ["...", "bad..example", "-bad.example", "bad-.example", "good.example%2fevil.example", "good.example%40evil.example", "GOOD.example", "127.0.0.1"] {
            XCTAssertThrowsError(try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
                publicKey: key.publicKey.rawRepresentation, installedVersion: "0.5.0", installedBuild: 5, runningOS: "14.4.0",
                releaseBase: "https://\(host)/releases/", assetPrefix: "Example-", minimumSequence: 1, checkpoint: .firstUse), host)
        }
    }
    func testCheckpointRejectsNonASCIIOrUnsafeProducts() throws {
        let digest = String(repeating: "a", count: 64)
        for product in ["test.\u{212A}eynod", "..", "a..b", "a_b"] {
            XCTAssertThrowsError(try ManifestCheckpoint(sequence: 1, payloadSHA256: digest, product: product, channel: "stable", keyID: digest))
        }
        XCTAssertThrowsError(try ManifestCheckpoint(sequence: 1, payloadSHA256: digest, product: "test.example.app", channel: "beta", keyID: digest))
    }
}
