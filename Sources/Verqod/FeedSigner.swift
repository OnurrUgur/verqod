import Foundation
import CryptoKit
import AppleArchive
import System
import Darwin

/// Why a key or feed command stopped. No case carries key material.
package enum FeedError: Error, Equatable, CustomStringConvertible {
    case keyFileExists, keyInsideRepository, keyFileUnsafe, keyUnreadable, cannotWrite(String)
    case sameKeyForBothRoles, wrongOnlineKey, wrongRootKey
    case feedUnreadable(String), noAuthorization, productMismatch
    case refused(String)

    package var description: String {
        switch self {
        case .keyFileExists: return "A file already exists there. A key is never overwritten."
        case .keyInsideRepository: return "That folder belongs to a Git repository. Keep private keys outside it, so they can't be committed."
        case .keyFileUnsafe: return "The key file must be a regular file that only you can read (mode 600)."
        case .keyUnreadable: return "The key file does not hold a Verqod private key."
        case .cannotWrite(let name): return "\(name) could not be written."
        case .sameKeyForBothRoles: return "The root key and the release key must be two different keys."
        case .wrongOnlineKey: return "This release key is not the one the current authorization allows."
        case .wrongRootKey: return "This root key did not sign the feed's current authorization. Installed apps would refuse the new one."
        case .feedUnreadable(let name): return "\(name) in the feed folder is damaged or not signed by the expected key."
        case .noAuthorization: return "The feed has no authorization.json yet. Run verqod authorize first."
        case .productMismatch: return "The feed belongs to a different app."
        case .refused(let reason): return reason
        }
    }
}

/// Ed25519 private keys as small text files, so that a vault, a removable disk
/// or a CI secret can hold them. The key itself is never printed.
package enum SigningKeyFile {
    /// Creates a key and returns its public half as Base64.
    package static func create(at file: URL) throws -> String {
        let file = file.standardizedFileURL
        var folder = file.deletingLastPathComponent().resolvingSymlinksInPath()
        while true {
            if FileManager.default.fileExists(atPath: folder.appendingPathComponent(".git").path) { throw FeedError.keyInsideRepository }
            if folder.path == "/" { break }
            folder.deleteLastPathComponent()
        }
        let key = Curve25519.Signing.PrivateKey()
        let descriptor = open(file.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw errno == EEXIST ? FeedError.keyFileExists : FeedError.cannotWrite(file.lastPathComponent) }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        do {
            guard fchmod(descriptor, 0o600) == 0 else { throw FeedError.keyFileUnsafe }
            try handle.write(contentsOf: Data((key.rawRepresentation.base64EncodedString() + "\n").utf8))
            try handle.synchronize()
        } catch { unlink(file.path); throw FeedError.cannotWrite(file.lastPathComponent) }
        return key.publicKey.rawRepresentation.base64EncodedString()
    }

    static func load(_ file: URL) throws -> Curve25519.Signing.PrivateKey {
        let descriptor = open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { throw FeedError.keyFileUnsafe }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var node = stat()
        guard fstat(descriptor, &node) == 0, node.st_mode & S_IFMT == S_IFREG, node.st_uid == geteuid(), node.st_mode & 0o077 == 0
            else { throw FeedError.keyFileUnsafe }
        guard node.st_size <= 256, let data = try? handle.readToEnd(),
              let raw = Data(base64Encoded: String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)),
              let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else { throw FeedError.keyUnreadable }
        return key
    }

    /// The public half of an existing key file, as Base64.
    package static func publicKey(of file: URL) throws -> String { try load(file).publicKey.rawRepresentation.base64EncodedString() }
}

/// Signs the two small files an app downloads to look for updates.
///
/// A feed folder holds `authorization.json`, `manifest.json` and `history/`.
/// Every signed file is kept in `history/`, which is never overwritten and which
/// decides the next numbers. `authorize` writes only there. `sign` then replaces
/// both current files together, after they passed the verifier the app uses.
/// Nothing is uploaded.
package enum FeedSigner {
    package struct Signed: Codable, Equatable, Sendable {
        package let file: String, epoch: UInt64, sequence: UInt64, expires: String
    }
    static let authorizationName = "authorization.json", manifestName = "manifest.json"
    static let day: Int64 = 86400

    /// Lets one release key sign a new range of releases.
    package static func authorize(product: String, rootKey: URL, releasePublicKey: String, days: Int, count: UInt64 = 1000,
                                  feed: URL, now: Date = Date()) throws -> Signed {
        guard (1...90).contains(days) else { throw FeedError.refused("An authorization lasts 1 to 90 days.") }
        guard (1...1000).contains(count) else { throw FeedError.refused("One authorization covers 1 to 1000 manifests.") }
        guard isSafeProduct(product) else { throw FeedError.refused("The product must be the app's bundle identifier.") }
        let root = try SigningKeyFile.load(rootKey)
        guard let release = Data(base64Encoded: releasePublicKey), (try? Curve25519.Signing.PublicKey(rawRepresentation: release)) != nil
            else { throw FeedError.refused("The release public key is not the Base64 text that verqod keygen printed.") }
        guard release != root.publicKey.rawRepresentation else { throw FeedError.sameKeyForBothRoles }
        let time = Int64(now.timeIntervalSince1970)
        let authority = try RootKeyAuthority(product: product, rootPublicKey: root.publicKey.rawRepresentation, minimumEpoch: 1, minimumSequence: 1)
        let lock = try lockFeed(feed)
        defer { withExtendedLifetime(lock) {} }
        let previous = try grants(feed, authority: authority).last?.verified.checkpoint
        let epoch = (previous?.epoch ?? 0) + 1, first = (previous?.maximumSequence ?? 0) + 1
        let payload = try KeyAuthorization(schema: 1, product: product, channel: "stable", epoch: epoch, onlinePublicKey: release,
                                           minimumSequence: first, maximumSequence: first + count - 1, issuedAt: time,
                                           expiresAt: time + Int64(days) * day).canonicalBytes()
        let envelope = try SignedEnvelope(keyID: sha256Hex(root.publicKey.rawRepresentation), payload: payload,
                                          signature: root.signature(for: KeyAuthorization.signingBytes(payload))).canonicalBytes()
        _ = try authority.verify(envelope: envelope, now: time, previous: previous)
        try record(envelope, as: "epoch/\(epoch)/authorization-\(sha256Hex(payload)).json", feed: feed)
        return Signed(file: authorizationName, epoch: epoch, sequence: first, expires: text(time + Int64(days) * day))
    }

    /// Signs the manifest of one archive. Run it again for the same archive to renew it.
    package static func sign(archive: URL, releaseKey: URL, days: Int, feed: URL, now: Date = Date()) throws -> Signed {
        guard (1...30).contains(days) else { throw FeedError.refused("A manifest lasts 1 to 30 days.") }
        guard let file = try? PrivateFile.copy(of: archive, maximum: ArchiveLimits.production.maximumTotalBytes) else { throw FeedError.refused("The archive can't be read.") }
        return try sign(file: file, app: sealedApp(in: file), releaseKey: releaseKey, days: days, feed: feed, now: now)
    }

    /// What the archive says about itself, from the configuration sealed in the app.
    struct SealedApp {
        let product: String, version: String, minimumOS: String, releaseBase: String, assetPrefix: String
        let build: UInt64, minimumEpoch: UInt64, minimumSequence: UInt64
        let rootPublicKey: Data
        var terms = Terms()
    }
    /// Values an installed app compares with the next release. It refuses one that changes them.
    struct Terms: Codable, Equatable {
        var fixed: [String: String] = [:]
        var minimumEpoch: UInt64 = 1, minimumSequence: UInt64 = 1, minimumLaunchableBuild: UInt64 = 1

        static let fixedKeys = ["TeamID", "HostExecutable", "HostEntitlements", "HelperIdentifier", "RootPublicKey", "ReleaseBase", "AssetPrefix",
                                "MetadataOrigin", "AuthorizationURL", "ManifestURL", "AssetRedirectHosts"]
        init() {}
        init(_ config: [String: Any]) throws {
            for key in Self.fixedKeys {
                var value = config[key] ?? ""
                if key == "AssetRedirectHosts", let hosts = value as? [String] { value = hosts.sorted() }
                fixed[key] = String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .fragmentsAllowed, .withoutEscapingSlashes]), as: UTF8.self)
            }
            minimumEpoch = config["MinimumEpoch"] as? UInt64 ?? 0
            minimumSequence = config["MinimumSequence"] as? UInt64 ?? 0
            minimumLaunchableBuild = config["MinimumLaunchableBuild"] as? UInt64 ?? 0
        }
        /// A value that is plain text in the app's configuration.
        func text(_ key: String) -> String {
            (try? JSONSerialization.jsonObject(with: Data((fixed[key] ?? "").utf8), options: .fragmentsAllowed)) as? String ?? ""
        }
        /// What installed apps would refuse in `next`.
        func refusals(of next: Terms) -> [String] {
            var changed = Self.fixedKeys.filter { fixed[$0] != next.fixed[$0] }
            if next.minimumEpoch < minimumEpoch { changed.append("MinimumEpoch (lowered)") }
            if next.minimumSequence < minimumSequence { changed.append("MinimumSequence (lowered)") }
            if next.minimumLaunchableBuild < minimumLaunchableBuild { changed.append("MinimumLaunchableBuild (lowered)") }
            return changed
        }
    }

    /// Signs the newest manifest again, with a later end. The archive is not
    /// needed: its size and hash come from the manifest that is already signed.
    package static func renew(releaseKey: URL, days: Int, feed: URL, now: Date = Date()) throws -> Signed {
        guard (1...30).contains(days) else { throw FeedError.refused("A manifest lasts 1 to 30 days.") }
        guard let terms = try lastTerms(feed), let rootKey = Data(base64Encoded: terms.text("RootPublicKey")), rootKey.count == 32,
              let current = try? Data(contentsOf: feed.appendingPathComponent(authorizationName)),
              let product = try? JSONDecoder().decode(KeyAuthorization.self, from: JSONDecoder().decode(SignedEnvelope.self, from: current).payload).product
            else { throw FeedError.refused("There is no signed release to renew yet. Run verqod sign first.") }
        let known = try grants(feed, authority: RootKeyAuthority(product: product, rootPublicKey: rootKey, minimumEpoch: 1, minimumSequence: 1))
        guard let last = try lastManifest(feed, known: known.map(\.verified)) else { throw FeedError.refused("There is no signed release to renew yet. Run verqod sign first.") }
        let app = SealedApp(product: product, version: last.version, minimumOS: last.minimumOS, releaseBase: terms.text("ReleaseBase"),
                            assetPrefix: terms.text("AssetPrefix"), build: last.build, minimumEpoch: terms.minimumEpoch,
                            minimumSequence: terms.minimumSequence, rootPublicKey: rootKey, terms: terms)
        return try sign(size: last.assetSize, sha256: last.sha256, app: app, releaseKey: releaseKey, days: days, feed: feed, now: now)
    }

    /// What can be said about a release before its archive exists. `sign` decides.
    package static func check(product: String, rootPublicKey: String, version: String, build: UInt64, releaseKey: URL, feed: URL, now: Date = Date()) throws {
        let key = try SigningKeyFile.load(releaseKey)
        guard let root = Data(base64Encoded: rootPublicKey), root.count == 32 else { throw FeedError.refused("The root public key is not the Base64 text that verqod keygen printed.") }
        let authority = try RootKeyAuthority(product: product, rootPublicKey: root, minimumEpoch: 1, minimumSequence: 1), known = try grants(feed, authority: authority)
        guard let envelope = known.last?.envelope else { throw FeedError.noAuthorization }
        let terms: KeyAuthorization
        do {
            _ = try authority.verify(envelope: envelope, now: Int64(now.timeIntervalSince1970), previous: nil)
            terms = try JSONDecoder().decode(KeyAuthorization.self, from: JSONDecoder().decode(SignedEnvelope.self, from: envelope).payload)
        } catch UpdateError.invalidValidity { throw FeedError.refused("The authorization has expired. Run verqod authorize with the root key.") }
        catch { throw FeedError.feedUnreadable(authorizationName) }
        guard terms.onlinePublicKey == key.publicKey.rawRepresentation else { throw FeedError.wrongOnlineKey }
        guard let last = try lastManifest(feed, known: known.map(\.verified)) else { return }
        guard try StableVersion(last.version) < StableVersion(version), last.build < build else {
            throw FeedError.refused("The feed already offers version \(last.version) (build \(last.build)). A release needs a higher version and a higher build.")
        }
    }

    static func sign(file: PrivateFile, app: SealedApp, releaseKey: URL, days: Int, feed: URL, now: Date) throws -> Signed {
        try sign(size: UInt64(file.size), sha256: file.sha256, app: app, releaseKey: releaseKey, days: days, feed: feed, now: now)
    }
    private static func sign(size: UInt64, sha256: String, app: SealedApp, releaseKey: URL, days: Int, feed: URL, now: Date) throws -> Signed {
        let key = try SigningKeyFile.load(releaseKey), time = Int64(now.timeIntervalSince1970)
        let authority = try RootKeyAuthority(product: app.product, rootPublicKey: app.rootPublicKey,
                                             minimumEpoch: app.minimumEpoch, minimumSequence: app.minimumSequence)
        let lock = try lockFeed(feed)
        defer { withExtendedLifetime(lock) {} }
        let known = try grants(feed, authority: RootKeyAuthority(product: app.product, rootPublicKey: app.rootPublicKey, minimumEpoch: 1, minimumSequence: 1))
        guard let envelope = known.last?.envelope else { throw FeedError.noAuthorization }
        let grant: VerifiedKeyAuthorization, terms: KeyAuthorization
        do {
            grant = try authority.verify(envelope: envelope, now: time, previous: nil)
            terms = try JSONDecoder().decode(KeyAuthorization.self, from: JSONDecoder().decode(SignedEnvelope.self, from: envelope).payload)
        } catch UpdateError.invalidValidity { throw FeedError.refused("The authorization has expired. Run verqod authorize with the root key.") }
        catch UpdateError.invalidConfiguration { throw FeedError.refused("The app requires a newer authorization than the one in this feed.") }
        catch { throw FeedError.feedUnreadable(authorizationName) }
        guard terms.onlinePublicKey == key.publicKey.rawRepresentation else { throw FeedError.wrongOnlineKey }

        let previous = try lastManifest(feed, known: known.map(\.verified))
        if let old = try lastTerms(feed) {
            let changed = old.refusals(of: app.terms)
            guard changed.isEmpty else {
                throw FeedError.refused("Installed apps would refuse this release, because it changes: \(changed.joined(separator: ", ")). Seal the app with the earlier values. If the change is intended, offer it as a manual download and start a new feed folder for it.")
            }
        }
        if let previous {
            let order = (try StableVersion(previous.version), try StableVersion(app.version))
            if order.0 == order.1 || previous.build == app.build {
                guard previous.version == app.version, previous.build == app.build, previous.sha256 == sha256
                    else { throw FeedError.refused("Version \(previous.version) (build \(previous.build)) was already published with different contents. Use a new version and build.") }
            } else if order.1 < order.0 || app.build < previous.build {
                throw FeedError.refused("Version \(app.version) (build \(app.build)) is older than the published \(previous.version) (build \(previous.build)).")
            }
        }
        let sequence = max(terms.minimumSequence, (previous?.sequence ?? 0) + 1)
        guard sequence <= terms.maximumSequence else { throw FeedError.refused("The authorization's manifests are used up. Run verqod authorize with the root key.") }
        // Never outlive the authorization: the app would refuse such a manifest.
        let expires = min(time + Int64(days) * day, terms.expiresAt)
        let payload = try ReleaseManifest(product: app.product, channel: "stable", version: app.version, build: app.build, sequence: sequence,
                                          issuedAt: time, expiresAt: expires, minimumOS: app.minimumOS,
                                          assetURL: app.releaseBase + "v" + app.version + "/" + app.assetPrefix + app.version + ".aar",
                                          assetSize: size, sha256: sha256).canonicalBytes()
        let signed = try SignedEnvelope(keyID: sha256Hex(key.publicKey.rawRepresentation), payload: payload,
                                        signature: key.signature(for: ReleaseManifest.signingBytes(payload))).canonicalBytes()
        // The same decision an installed older version will make.
        let result = try grant.verifyRelease(envelope: signed, now: time, checkpoint: .firstUse) { online, floor, checkpoint in
            try UpdatePolicy(product: app.product, channel: "stable", officialBuild: true, publicKey: online, installedVersion: "0.0.0",
                             installedBuild: 1, runningOS: app.minimumOS, releaseBase: app.releaseBase, assetPrefix: app.assetPrefix,
                             assetExtension: "aar", maximumArchiveSize: UInt64(ArchiveLimits.production.maximumTotalBytes),
                             minimumSequence: max(app.minimumSequence, floor), checkpoint: checkpoint)
        }
        switch result {
        case .available(let release): guard release.isFresh(at: time) else { throw FeedError.refused("The manifest would not be valid now.") }
        case .noInstallableUpdate where app.build == 1: break // the very first build has no older one to update
        default: throw FeedError.refused("Verqod's own verifier does not offer this manifest as an update.")
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try record(encoder.encode(app.terms), as: "epoch/\(terms.epoch)/app-\(sequence).json", feed: feed)
        try record(signed, as: "epoch/\(terms.epoch)/manifest-\(sequence)-\(sha256Hex(payload)).json", feed: feed)
        for (name, data) in [(authorizationName, envelope), (manifestName, signed)] {
            do { try data.write(to: feed.appendingPathComponent(name), options: .atomic) } catch { throw FeedError.cannotWrite(name) }
        }
        return Signed(file: manifestName, epoch: terms.epoch, sequence: sequence, expires: text(expires))
    }

    // MARK: Reading

    static func sealedApp(in file: PrivateFile) throws -> SealedApp {
        guard let root = firstEntryName(file), let archive = try? UpdatePackager.readBack(file, root: root),
              let info = try? archive.data(of: root + "/Contents/Info.plist"),
              let plist = try? PropertyListSerialization.propertyList(from: info, format: nil) as? [String: Any],
              let config = plist["VerqodConfiguration"] as? [String: Any], IntegrationDiagnostics.missingKeys(config).isEmpty,
              let product = config["HostBundleIdentifier"] as? String, let version = config["HostVersion"] as? String,
              let build = config["HostBuild"] as? UInt64, let base = config["ReleaseBase"] as? String, let prefix = config["AssetPrefix"] as? String,
              let epoch = config["MinimumEpoch"] as? UInt64, let sequence = config["MinimumSequence"] as? UInt64,
              let key = (config["RootPublicKey"] as? String).flatMap({ Data(base64Encoded: $0) })
            else { throw FeedError.refused("This is not an archive that verqod pack wrote.") }
        guard let system = minimumOS(plist["LSMinimumSystemVersion"] as? String)
            else { throw FeedError.refused("The app's Info.plist needs LSMinimumSystemVersion, such as 14.0.") }
        return SealedApp(product: product, version: version, minimumOS: system, releaseBase: base, assetPrefix: prefix, build: build,
                         minimumEpoch: epoch, minimumSequence: sequence, rootPublicKey: key, terms: try Terms(config))
    }

    /// "14" and "14.0" mean 14.0.0; the manifest needs all three numbers.
    static func minimumOS(_ text: String?) -> String? {
        guard var parts = text?.split(separator: ".", omittingEmptySubsequences: false).map(String.init), (1...3).contains(parts.count) else { return nil }
        while parts.count < 3 { parts.append("0") }
        let full = parts.joined(separator: ".")
        return (try? StableVersion(full)) == nil ? nil : full
    }

    static func firstEntryName(_ file: PrivateFile) -> String? {
        try? file.withDecoder(complete: false) { decoder in
            guard let header = try decoder.readHeader(), case .string(_, let path)? = header.field(forKey: ArchiveHeader.FieldKey("PAT")) else { return nil }
            return path
        }
    }

    /// Every authorization of this feed, oldest first.
    private static func grants(_ feed: URL, authority: RootKeyAuthority) throws -> [(envelope: Data, verified: VerifiedKeyAuthorization)] {
        let files = recorded("authorization-", in: feed), manifests = recorded("manifest-", in: feed)
        // A current file that history doesn't know means that history is incomplete.
        for (name, known) in [(authorizationName, files), (manifestName, manifests)] {
            guard let current = try? Data(contentsOf: feed.appendingPathComponent(name)) else { continue }
            guard known.contains(where: { (try? Data(contentsOf: $0)) == current }) else { throw FeedError.feedUnreadable("history") }
        }
        return try files.map { file in
            do {
                let bytes = try Data(contentsOf: file)
                let issued = try JSONDecoder().decode(KeyAuthorization.self, from: JSONDecoder().decode(SignedEnvelope.self, from: bytes).payload).issuedAt
                return (bytes, try authority.verifyHistorical(envelope: bytes, acceptedAt: issued))
            }
            catch UpdateError.invalidSignature { throw FeedError.wrongRootKey }
            catch UpdateError.wrongProductOrChannel { throw FeedError.productMismatch }
            catch { throw FeedError.feedUnreadable(file.lastPathComponent) }
        }.sorted { $0.verified.checkpoint.epoch < $1.verified.checkpoint.epoch }
    }

    /// The newest manifest ever signed for this feed, authenticated with the authorization it was signed under.
    private static func lastManifest(_ feed: URL, known: [VerifiedKeyAuthorization]) throws -> ReleaseManifest? {
        try recorded("manifest-", in: feed).map { file -> ReleaseManifest in
            guard let bytes = try? Data(contentsOf: file), known.contains(where: { (try? $0.historicalManifest(bytes)) != nil })
                else { throw FeedError.feedUnreadable(file.lastPathComponent) }
            return try JSONDecoder().decode(ReleaseManifest.self, from: JSONDecoder().decode(SignedEnvelope.self, from: bytes).payload)
        }.max { $0.sequence < $1.sequence }
    }

    private static func lastTerms(_ feed: URL) throws -> Terms? {
        try recorded("app-", in: feed).map { file -> (UInt64, Terms) in
            guard let number = UInt64(file.deletingPathExtension().lastPathComponent.dropFirst("app-".count)), let data = try? Data(contentsOf: file),
                  let terms = try? JSONDecoder().decode(Terms.self, from: data) else { throw FeedError.feedUnreadable(file.lastPathComponent) }
            return (number, terms)
        }.max { $0.0 < $1.0 }?.1
    }

    private static func recorded(_ prefix: String, in feed: URL) -> [URL] {
        let folder = feed.appendingPathComponent("history/epoch")
        return ((try? FileManager.default.subpathsOfDirectory(atPath: folder.path)) ?? [])
            .map { folder.appendingPathComponent($0) }.filter { $0.lastPathComponent.hasPrefix(prefix) }
    }

    // MARK: Writing

    private static func record(_ bytes: Data, as path: String, feed: URL) throws {
        let file = feed.appendingPathComponent("history/" + path)
        do {
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try UpdatePackager.write(bytes, to: file)
        } catch { throw FeedError.cannotWrite(file.lastPathComponent) }
    }

    /// One command at a time per feed, so two can't use the same number. Released when the result goes away.
    private static func lockFeed(_ feed: URL) throws -> FileHandle {
        let folder = feed.appendingPathComponent("history")
        guard (try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)) != nil else { throw FeedError.cannotWrite("history") }
        let descriptor = open(folder.appendingPathComponent(".lock").path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw FeedError.cannotWrite("history") }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else { throw FeedError.refused("Another verqod command is using this feed.") }
        return handle
    }
    static func text(_ time: Int64) -> String { ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: TimeInterval(time))) }
}
