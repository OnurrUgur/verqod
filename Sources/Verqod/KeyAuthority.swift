import Foundation
import CryptoKit

/// Versioned, canonical authorization signed by a pinned offline root.
/// The private root and online key are never required by the verifier.
struct KeyAuthorization: Codable {
    let schema: Int
    let product: String
    let channel: String
    let epoch: UInt64
    let onlinePublicKey: Data
    let minimumSequence: UInt64
    let maximumSequence: UInt64
    let issuedAt: Int64
    let expiresAt: Int64

    func canonicalBytes() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
    static func signingBytes(_ bytes: Data) -> Data {
        Data("NativeMacUpdater/key-authorization/v1\u{0}".utf8) + bytes
    }
}

/// Must be stored jointly with manifest checkpoint, not separately reset.
/// This prototype does not yet persist the authorization high-water mark.
struct KeyAuthorizationCheckpoint: Equatable {
    let rootID: String
    let product: String
    let epoch: UInt64
    let maximumSequence: UInt64
    let payloadDigest: String
    fileprivate init(rootID: String, authorization: KeyAuthorization, payload: Data) {
        self.rootID = rootID
        product = authorization.product
        epoch = authorization.epoch
        maximumSequence = authorization.maximumSequence
        payloadDigest = sha256Hex(payload)
    }
}

struct VerifiedKeyAuthorization {
    let checkpoint: KeyAuthorizationCheckpoint
    private let authorization: KeyAuthorization
    fileprivate init(checkpoint: KeyAuthorizationCheckpoint, authorization: KeyAuthorization) {
        self.checkpoint = checkpoint
        self.authorization = authorization
    }

    /// The highest epoch and sequence floors this grant itself satisfies.
    var satisfiableFloors: (epoch: UInt64, sequence: UInt64) {
        (authorization.epoch, authorization.minimumSequence)
    }
    func contains(_ c: ManifestCheckpoint) -> Bool {
        c.product.utf8.elementsEqual(authorization.product.utf8) &&
        c.channel.utf8.elementsEqual(authorization.channel.utf8) &&
        c.keyID == sha256Hex(authorization.onlinePublicKey) &&
        c.sequence >= authorization.minimumSequence && c.sequence <= authorization.maximumSequence
    }
    func activePolicy(checkpoint: CheckpointState,
                      policy: (Data, UInt64, CheckpointState) throws -> UpdatePolicy) throws -> UpdatePolicy {
        let p = try policy(authorization.onlinePublicKey, authorization.minimumSequence, checkpoint)
        guard p.canCheck, p.keyID == sha256Hex(authorization.onlinePublicKey) else { throw UpdateError.unsupportedBuild }
        return p
    }

    /// Historical evidence only. Verify signature and immutable protocol
    /// scope independently of the running build's transport configuration.
    /// The result is a checkpoint, never an installable release.
    func historicalManifest(_ bytes: Data) throws -> (ManifestCheckpoint, Int64) {
        guard !bytes.isEmpty, bytes.count <= 96 * 1024,
              let envelope = try? JSONDecoder().decode(SignedEnvelope.self, from: bytes),
              envelope.schema == 1, (try? envelope.canonicalBytes()) == bytes,
              !envelope.payload.isEmpty, envelope.payload.count <= 64 * 1024,
              envelope.signature.count == 64,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: authorization.onlinePublicKey),
              envelope.keyID.utf8.elementsEqual(sha256Hex(authorization.onlinePublicKey).utf8),
              key.isValidSignature(envelope.signature, for: ReleaseManifest.signingBytes(envelope.payload)) else { throw UpdateError.invalidSignature }
        guard let m = try? JSONDecoder().decode(ReleaseManifest.self, from: envelope.payload), m.schema == 1,
              (try? m.canonicalBytes()) == envelope.payload,
              m.product.utf8.elementsEqual(authorization.product.utf8), m.channel.utf8.elementsEqual(authorization.channel.utf8),
              m.sequence >= authorization.minimumSequence, m.sequence <= authorization.maximumSequence,
              m.issuedAt >= authorization.issuedAt, m.expiresAt <= authorization.expiresAt,
              m.expiresAt > m.issuedAt, m.expiresAt - m.issuedAt <= 30 * 86400,
              m.build > 0, m.assetSize > 0, m.assetSize <= UInt64(ArchiveLimits.ceiling),
              m.sha256.utf8.count == 64, m.sha256.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              (try? StableVersion(m.version)) != nil, (try? StableVersion(m.minimumOS)) != nil else { throw UpdateError.invalidManifest }
        let checkpoint = try ManifestCheckpoint(sequence: m.sequence, payloadSHA256: sha256Hex(envelope.payload),
                                                product: m.product, channel: m.channel, keyID: envelope.keyID)
        return (checkpoint, m.issuedAt)
    }

    /// The host must supply the current authenticated manifest checkpoint for
    /// this epoch. The new epoch's signed lower bound is strictly above the
    /// prior epoch's entire range; rotation is not a caller-selected key swap.
    func verifyRelease(envelope: Data, now: Int64, checkpoint: CheckpointState,
                       policy: (Data, UInt64, CheckpointState) throws -> UpdatePolicy) throws -> UpdateAvailability {
        guard (1...4_102_444_800).contains(now),
              authorization.issuedAt <= now + 300, authorization.expiresAt > now else { throw UpdateError.invalidValidity }
        let p = try activePolicy(checkpoint: checkpoint, policy: policy)
        // Base policy authenticates the envelope and enforces its exact wire
        // format, origin, product, OS, build and existing manifest high water.
        let result = try p.verify(envelope: envelope, now: now)
        let verified: ManifestCheckpoint
        switch result {
        case .available(let release): verified = release.checkpoint
        case .upToDate(let c), .noInstallableUpdate(let c), .requiresNewerOS(_, let c): verified = c
        }
        guard verified.product.utf8.elementsEqual(authorization.product.utf8),
              verified.channel.utf8.elementsEqual(authorization.channel.utf8),
              verified.sequence >= authorization.minimumSequence,
              verified.sequence <= authorization.maximumSequence else { throw UpdateError.replayedManifest }
        // Re-decode only previously authenticated, bounded, canonical bytes.
        let signed = try JSONDecoder().decode(SignedEnvelope.self, from: envelope)
        let manifest = try JSONDecoder().decode(ReleaseManifest.self, from: signed.payload)
        guard manifest.issuedAt >= authorization.issuedAt, manifest.expiresAt <= authorization.expiresAt else { throw UpdateError.invalidValidity }
        return result
    }
}

struct RootKeyAuthority {
    private let product: String
    private let rootKey: Curve25519.Signing.PublicKey
    private let rootID: String
    private let minimumEpoch: UInt64
    private let minimumSequence: UInt64

    init(product: String, rootPublicKey: Data, minimumEpoch: UInt64, minimumSequence: UInt64) throws {
        guard isSafeProduct(product), minimumEpoch > 0, minimumSequence > 0,
              let rootKey = try? Curve25519.Signing.PublicKey(rawRepresentation: rootPublicKey) else { throw UpdateError.invalidConfiguration }
        self.product = product; self.rootKey = rootKey; self.rootID = sha256Hex(rootPublicKey)
        self.minimumEpoch = minimumEpoch; self.minimumSequence = minimumSequence
    }

    func verify(envelope bytes: Data, now: Int64, previous: KeyAuthorizationCheckpoint?) throws -> VerifiedKeyAuthorization {
        try validate(envelope: bytes, now: now, previous: previous, applyCompiledFloor: true)
    }
    /// Only reconstruct authenticated persisted history; never use this proof
    /// as current authorization without calling verify against the active floor.
    func verifyHistorical(envelope: Data, acceptedAt: Int64) throws -> VerifiedKeyAuthorization {
        try validate(envelope: envelope, now: acceptedAt, previous: nil, applyCompiledFloor: false)
    }
    private func validate(envelope bytes: Data, now: Int64, previous: KeyAuthorizationCheckpoint?, applyCompiledFloor: Bool) throws -> VerifiedKeyAuthorization {
        guard !bytes.isEmpty, bytes.count <= 8192,
              let envelope = try? JSONDecoder().decode(SignedEnvelope.self, from: bytes),
              envelope.schema == 1, (try? envelope.canonicalBytes()) == bytes,
              !envelope.payload.isEmpty, envelope.payload.count <= 4096 else { throw UpdateError.invalidManifest }
        guard envelope.keyID.utf8.elementsEqual(rootID.utf8), envelope.signature.count == 64,
              rootKey.isValidSignature(envelope.signature, for: KeyAuthorization.signingBytes(envelope.payload)) else { throw UpdateError.invalidSignature }
        guard let auth = try? JSONDecoder().decode(KeyAuthorization.self, from: envelope.payload),
              auth.schema == 1, (try? auth.canonicalBytes()) == envelope.payload else { throw UpdateError.invalidManifest }
        guard auth.product.utf8.elementsEqual(product.utf8), auth.channel.utf8.elementsEqual("stable".utf8) else { throw UpdateError.wrongProductOrChannel }
        guard (1...4_102_444_800).contains(now), (1...4_102_444_800).contains(auth.issuedAt),
              (1...4_102_444_800).contains(auth.expiresAt),
              auth.issuedAt <= now + 300, auth.expiresAt > now, auth.expiresAt > auth.issuedAt,
              auth.expiresAt - auth.issuedAt <= 90 * 86400 else { throw UpdateError.invalidValidity }
        guard auth.epoch > 0, auth.minimumSequence > 0,
              !applyCompiledFloor || (auth.epoch >= minimumEpoch && auth.minimumSequence >= minimumSequence),
              auth.maximumSequence >= auth.minimumSequence,
              auth.maximumSequence - auth.minimumSequence < 1000,
              auth.onlinePublicKey != rootKey.rawRepresentation,
              (try? Curve25519.Signing.PublicKey(rawRepresentation: auth.onlinePublicKey)) != nil else { throw UpdateError.invalidConfiguration }
        let current = KeyAuthorizationCheckpoint(rootID: rootID, authorization: auth, payload: envelope.payload)
        if let previous {
            guard previous.rootID == rootID, previous.product.utf8.elementsEqual(product.utf8),
                  auth.epoch >= previous.epoch else { throw UpdateError.replayedManifest }
            if auth.epoch == previous.epoch {
                guard current == previous else { throw UpdateError.replayedManifest }
            } else {
                guard auth.minimumSequence > previous.maximumSequence else { throw UpdateError.replayedManifest }
            }
        }
        return VerifiedKeyAuthorization(checkpoint: current, authorization: auth)
    }
}
