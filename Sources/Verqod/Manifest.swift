import Foundation
import CryptoKit

/// Why the engine refused something.
public enum UpdateError: Error, Equatable {
    case invalidConfiguration, unsupportedBuild, invalidSignature, invalidManifest, checkpointUnavailable
    case wrongProductOrChannel, invalidValidity, replayedManifest
    case invalidVersion, invalidAsset, archiveMismatch, invalidTransition
}

public struct StableVersion: Comparable, Sendable {
    public let major: UInt64
    public let minor: UInt64
    public let patch: UInt64

    public init(_ text: String) throws {
        let fields = text.split(separator: ".", omittingEmptySubsequences: false)
        guard fields.count == 3 else { throw UpdateError.invalidVersion }
        func parse(_ field: Substring) throws -> UInt64 {
            let bytes = field.utf8
            guard !bytes.isEmpty, bytes.count <= 20,
                  bytes.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                  bytes.count == 1 || bytes.first != 48,
                  let value = UInt64(field) else { throw UpdateError.invalidVersion }
            return value
        }
        major = try parse(fields[0]); minor = try parse(fields[1]); patch = try parse(fields[2])
    }

    fileprivate static var zero: Self { Self(major: 0, minor: 0, patch: 0) }
    private init(major: UInt64, minor: UInt64, patch: UInt64) { self.major = major; self.minor = minor; self.patch = patch }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        return lhs.patch < rhs.patch
    }
}

private func canonicalJSON<T: Encodable>(_ value: T) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(value)
}

func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func isHexDigest(_ text: String) -> Bool {
    text.utf8.count == 64 && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

func isSafeProduct(_ value: String) -> Bool {
    !value.isEmpty && value.utf8.count <= 128 && value.utf8.allSatisfy {
        (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 46
    } && value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty }
}

func isCanonicalDNSHost(_ host: String) -> Bool {
    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard host.utf8.count <= 253, labels.count >= 2, let last = labels.last,
          last.utf8.contains(where: { (97...122).contains($0) }) else { return false }
    return labels.allSatisfy { label in
        !label.isEmpty && label.utf8.count <= 63 && label.utf8.first != 45 && label.utf8.last != 45 &&
        label.utf8.allSatisfy { (48...57).contains($0) || (97...122).contains($0) || $0 == 45 }
    }
}

public struct ReleaseManifest: Codable, Equatable, Sendable {
    public let schema: Int
    public let product: String
    public let channel: String
    public let version: String
    public let build: UInt64
    public let sequence: UInt64
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let minimumOS: String
    public let assetURL: String
    public let assetSize: UInt64
    public let sha256: String

    public init(schema: Int = 1, product: String, channel: String, version: String, build: UInt64, sequence: UInt64, issuedAt: Int64, expiresAt: Int64, minimumOS: String, assetURL: String, assetSize: UInt64, sha256: String) {
        self.schema = schema; self.product = product; self.channel = channel; self.version = version
        self.build = build; self.sequence = sequence; self.issuedAt = issuedAt; self.expiresAt = expiresAt
        self.minimumOS = minimumOS; self.assetURL = assetURL; self.assetSize = assetSize; self.sha256 = sha256
    }
    public func canonicalBytes() throws -> Data { try canonicalJSON(self) }

    /// Sign the exact bytes with an explicit protocol domain separator, never an arbitrary raw message.
    public static func signingBytes(_ payload: Data) -> Data {
        Data("NativeMacUpdater/manifest/v1\u{0}".utf8) + payload
    }
}

public struct SignedEnvelope: Codable, Sendable {
    public let schema: Int
    public let keyID: String
    public let payload: Data
    public let signature: Data
    public init(schema: Int = 1, keyID: String, payload: Data, signature: Data) {
        self.schema = schema; self.keyID = keyID; self.payload = payload; self.signature = signature
    }
    public func canonicalBytes() throws -> Data { try canonicalJSON(self) }
}

/// A host must persist this after successful validation and fail closed on unexpected state loss.
/// `VerqodUpdater` and the helper do that for you, in the Keychain. This type is for a verifier of your own.
public struct ManifestCheckpoint: Equatable, Sendable {
    public let sequence: UInt64
    public let payloadSHA256: String
    public let product: String
    public let channel: String
    public let keyID: String
    public init(sequence: UInt64, payloadSHA256: String, product: String, channel: String, keyID: String) throws {
        guard sequence > 0, isHexDigest(payloadSHA256), isHexDigest(keyID), isSafeProduct(product), channel.utf8.elementsEqual("stable".utf8) else { throw UpdateError.invalidConfiguration }
        self.sequence = sequence; self.payloadSHA256 = payloadSHA256; self.product = product; self.channel = channel; self.keyID = keyID
    }
}

public enum CheckpointState: Sendable {
    case firstUse
    case loaded(ManifestCheckpoint)
    case unavailable
}

public struct VerifiedRelease: Sendable {
    public let manifest: ReleaseManifest
    public let checkpoint: ManifestCheckpoint
    fileprivate let payload: Data
    fileprivate let signature: Data
    fileprivate init(manifest: ReleaseManifest, checkpoint: ManifestCheckpoint, payload: Data, signature: Data) {
        self.manifest = manifest; self.checkpoint = checkpoint; self.payload = payload; self.signature = signature
    }
    var authenticatedPayloadDigest:Data { Data(SHA256.hash(data:payload)) }
    /// Time revalidation for subsequent steps; callers still need the current persistent checkpoint and installed build.
    func isFresh(at now: Int64) -> Bool {
        (1...4_102_444_800).contains(now) && manifest.issuedAt <= now + 300 && manifest.expiresAt > now
    }
}

public enum UpdateAvailability: Sendable {
    case upToDate(ManifestCheckpoint)
    case noInstallableUpdate(ManifestCheckpoint)
    case requiresNewerOS(minimum: String, checkpoint: ManifestCheckpoint)
    case available(VerifiedRelease)
}

/// One-check immutable policy snapshot. Reconstruct with the freshly persisted checkpoint for every check; never reuse a stale instance.
public struct UpdatePolicy: Sendable {
    /// Check before any network request; source and developer builds must be compiled without official feed access.
    public let canCheck: Bool
    public let keyID: String
    private let product: String
    private let channel: String
    private let key: Curve25519.Signing.PublicKey?
    private let installedVersion: StableVersion
    private let installedBuild: UInt64
    private let runningOS: StableVersion
    private let releaseBase: String
    private let assetPrefix: String
    private let assetExtension: String
    private let maximumArchiveSize: UInt64
    private let checkpoint: ManifestCheckpoint?
    private let minimumSequence: UInt64

    /// No release URLs or public keys required in dev builds. Prefer not linking the updater at all there.
    public static var disabled: Self { Self() }
    private init() {
        canCheck = false; keyID = ""; product = ""; channel = ""; key = nil
        installedVersion = .zero; installedBuild = 0; runningOS = .zero; releaseBase = ""; assetPrefix = ""; assetExtension = ""
        maximumArchiveSize = 0; checkpoint = nil; minimumSequence = 0
    }

    public init(product: String, channel: String, officialBuild: Bool, publicKey: Data,
                installedVersion: String, installedBuild: UInt64, runningOS: String,
                releaseBase: String, assetPrefix: String, assetExtension: String = "aar", maximumArchiveSize: UInt64 = 64 * 1024 * 1024,
                minimumSequence: UInt64, checkpoint: CheckpointState) throws {
        guard officialBuild else { self = .disabled; return }
        // All values are supplied by the host, not the release response. Exactly one file name is accepted for each version.
        let safeToken: (String) -> Bool = { value in
            !value.isEmpty && value.utf8.count <= 128 && value.utf8.allSatisfy {
                (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 46 || $0 == 95
            }
        }
        guard isSafeProduct(product),
              channel == "stable", safeToken(assetPrefix), !assetPrefix.contains(".."), ["dmg", "aar"].contains(assetExtension),
              releaseBase.utf8.count <= 2048,
              let url = URLComponents(string: releaseBase), url.scheme == "https", let host = url.host, isCanonicalDNSHost(host), url.percentEncodedHost == host,
              url.user == nil, url.password == nil, url.port == nil, url.query == nil, url.fragment == nil,
              url.percentEncodedPath.hasSuffix("/"), url.percentEncodedPath.hasPrefix("/"),
              !url.percentEncodedPath.contains("//"),
              url.percentEncodedPath.split(separator: "/").allSatisfy({ safeToken(String($0)) && $0 != "." && $0 != ".." }),
              url.string == releaseBase, installedBuild > 0, minimumSequence > 0, maximumArchiveSize > 0, maximumArchiveSize <= UInt64(ArchiveLimits.ceiling),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else { throw UpdateError.invalidConfiguration }
        guard let installed = try? StableVersion(installedVersion), let os = try? StableVersion(runningOS) else { throw UpdateError.invalidConfiguration }
        let fingerprint = sha256Hex(publicKey)
        let stored: ManifestCheckpoint?
        switch checkpoint {
        case .firstUse: stored = nil
        case .unavailable: throw UpdateError.checkpointUnavailable
        case .loaded(let existing):
            guard existing.product.utf8.elementsEqual(product.utf8), existing.channel.utf8.elementsEqual(channel.utf8), existing.keyID.utf8.elementsEqual(fingerprint.utf8) else { throw UpdateError.invalidConfiguration }
            stored = existing
        }
        self.product = product; self.channel = channel; self.canCheck = officialBuild; self.key = key
        self.keyID = fingerprint
        self.installedVersion = installed; self.installedBuild = installedBuild
        self.runningOS = os; self.releaseBase = releaseBase; self.assetPrefix = assetPrefix; self.assetExtension = assetExtension
        self.maximumArchiveSize = maximumArchiveSize; self.checkpoint = stored; self.minimumSequence = minimumSequence
    }

    /// Public entry point: one bounded canonical envelope, verified before decoding its signed payload.
    public func verify(envelope bytes: Data, now: Int64) throws -> UpdateAvailability {
        guard canCheck else { throw UpdateError.unsupportedBuild }
        guard !bytes.isEmpty, bytes.count <= 96 * 1024,
              let envelope = try? JSONDecoder().decode(SignedEnvelope.self, from: bytes),
              envelope.schema == 1, (try? envelope.canonicalBytes()) == bytes else { throw UpdateError.invalidManifest }
        guard envelope.keyID.utf8.elementsEqual(keyID.utf8) else { throw UpdateError.invalidSignature }
        return try verify(payload: envelope.payload, signature: envelope.signature, now: now)
    }

    /// Rerun complete authenticated availability under the current installed
    /// build, OS, configuration and loaded checkpoint just before the gate.
    func revalidate(_ release: VerifiedRelease, now: Int64) throws {
        guard let checkpoint, checkpoint == release.checkpoint,
              case .available(let current) = try verify(payload: release.payload, signature: release.signature, now: now),
              current.checkpoint == release.checkpoint else { throw UpdateError.invalidTransition }
    }

    // Internal for boundary tests. The public protocol always carries key ID and signature atomically.
    func verify(payload: Data, signature: Data, now: Int64) throws -> UpdateAvailability {
        guard canCheck, let key else { throw UpdateError.unsupportedBuild }
        guard !payload.isEmpty, payload.count <= 64 * 1024 else { throw UpdateError.invalidManifest }
        guard signature.count == 64, key.isValidSignature(signature, for: ReleaseManifest.signingBytes(payload)) else {
            throw UpdateError.invalidSignature
        }
        // Round trip pins the wire format, rejects duplicate/unknown keys and ambiguous JSON encodings.
        guard let m = try? JSONDecoder().decode(ReleaseManifest.self, from: payload), m.schema == 1,
              (try? m.canonicalBytes()) == payload else { throw UpdateError.invalidManifest }
        guard m.product.utf8.elementsEqual(product.utf8), m.channel.utf8.elementsEqual(channel.utf8) else { throw UpdateError.wrongProductOrChannel }
        // Unix seconds bounded to year 2100 avoids integer-overflow arithmetic; max lifetime 30 days, 5 min clock skew.
        let timeLimit: Int64 = 4_102_444_800
        guard (1...timeLimit).contains(now), (1...timeLimit).contains(m.issuedAt), (1...timeLimit).contains(m.expiresAt),
              m.issuedAt <= now + 300, m.expiresAt > now, m.expiresAt > m.issuedAt,
              m.expiresAt - m.issuedAt <= 30 * 86400 else { throw UpdateError.invalidValidity }
        guard m.sequence > 0 else { throw UpdateError.invalidManifest }
        guard m.sequence >= minimumSequence else { throw UpdateError.replayedManifest }
        let current = try ManifestCheckpoint(sequence: m.sequence, payloadSHA256: sha256Hex(payload), product: product, channel: channel, keyID: keyID)
        if let checkpoint {
            guard current.sequence >= checkpoint.sequence,
                  current.sequence != checkpoint.sequence || current.payloadSHA256 == checkpoint.payloadSHA256 else {
                throw UpdateError.replayedManifest
            }
        }
        let version = try StableVersion(m.version)
        let os = try StableVersion(m.minimumOS)
        let expectedURL = releaseBase + "v" + m.version + "/" + assetPrefix + m.version + "." + assetExtension
        guard m.assetSize > 0, m.assetSize <= maximumArchiveSize, isHexDigest(m.sha256),
              m.assetURL.utf8.elementsEqual(expectedURL.utf8) else {
            throw UpdateError.invalidAsset
        }
        if version == installedVersion && m.build == installedBuild { return .upToDate(current) }
        guard version > installedVersion, m.build > installedBuild else { return .noInstallableUpdate(current) }
        guard runningOS >= os else { return .requiresNewerOS(minimum: m.minimumOS, checkpoint: current) }
        return .available(VerifiedRelease(manifest: m, checkpoint: current, payload: payload, signature: signature))
    }
}
