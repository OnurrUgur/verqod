import Foundation

/// One atomic record so a new root authorization cannot be forgotten while
/// the old manifest checkpoint remains current. The historical root signature
/// is revalidated on every load, even if now expired; current authorization
/// must be fresh before any install gate opens. This remains file-only test
/// storage, not a same-UID tamper-resistant production anchor.
private struct RotatingRecord: Codable {
    let schema: Int
    let authorization: Data
    let acceptedAt: Int64
    let observedAt: Int64
    let manifest: CheckpointRecord?
    init(authorization: Data, acceptedAt: Int64, observedAt: Int64, manifest: CheckpointRecord?) {
        schema = 1
        self.authorization = authorization; self.acceptedAt = acceptedAt
        self.observedAt = observedAt; self.manifest = manifest
    }

    func canonicalBytes() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
    func historicalProof(_ authority: RootKeyAuthority) throws -> VerifiedKeyAuthorization {
        guard schema == 1, (1...4_102_444_800).contains(observedAt),
              acceptedAt > 0, acceptedAt <= observedAt else { throw UpdateError.checkpointUnavailable }
        let proof = try authority.verifyHistorical(envelope: authorization, acceptedAt: acceptedAt)
        if let manifest {
            guard manifest.observedAt >= acceptedAt, manifest.observedAt <= observedAt,
                  proof.contains(try manifest.checkpoint()) else { throw UpdateError.checkpointUnavailable }
        }
        return proof
    }
    func effectiveTime(_ now: Int64) throws -> Int64 {
        guard (1...4_102_444_800).contains(now), now >= observedAt - 300 else { throw UpdateError.invalidValidity }
        return max(now, observedAt)
    }
}

struct RotatingReleaseVerifier {
    private let store: PersistentCheckpointStore
    private let authority: RootKeyAuthority
    private let policy: (Data, UInt64, CheckpointState) throws -> UpdatePolicy
    private static let limit = 16 * 1024
    init(directory: URL, authority: RootKeyAuthority,
         policy: @escaping (Data, UInt64, CheckpointState) throws -> UpdatePolicy) {
        store = PersistentCheckpointStore(directory: directory)
        self.authority = authority; self.policy = policy
    }
    private func load(_ dir: Int32) throws -> RotatingRecord {
        let bytes = try store.readBytes(dir, maximum: Self.limit)
        guard let r = try? JSONDecoder().decode(RotatingRecord.self, from: bytes),
              (try? r.canonicalBytes()) == bytes else { throw UpdateError.checkpointUnavailable }
        _ = try r.historicalProof(authority)
        return r
    }
    private func save(_ r: RotatingRecord, dir: Int32, provision: Bool = false) throws {
        try store.writeBytes(r.canonicalBytes(), dir: dir, provision: provision, maximum: Self.limit)
    }
    func provision(authorization: Data, now: Int64) throws {
        let proof = try authority.verify(envelope: authorization, now: now, previous: nil)
        _ = try proof.activePolicy(checkpoint: .firstUse, policy: policy)
        try store.withLock(provision: true) { dir in
            try save(RotatingRecord(authorization: authorization, acceptedAt: now, observedAt: now, manifest: nil), dir: dir, provision: true)
        }
    }
    func check(authorization: Data, manifest: Data, now: Int64) throws -> UpdateAvailability {
        try store.withLock { dir in
            let previous = try load(dir)
            let time = try previous.effectiveTime(now)
            let before = try previous.historicalProof(authority)
            let proof = try authority.verify(envelope: authorization, now: time, previous: before.checkpoint)
            let sameEpoch = proof.checkpoint == before.checkpoint
            let oldManifest = sameEpoch ? previous.manifest : nil
            let state: CheckpointState
            if let oldManifest { state = try .loaded(oldManifest.checkpoint()) } else { state = .firstUse }
            _ = try proof.activePolicy(checkpoint: state, policy: policy)
            let accepted = sameEpoch ? previous.acceptedAt : time
            // A valid newer root authorization retires the previous signer
            // even if the subsequent online manifest is absent or invalid.
            if !sameEpoch {
                try save(RotatingRecord(authorization: authorization, acceptedAt: accepted, observedAt: time, manifest: nil), dir: dir)
            }
            let result = try proof.verifyRelease(envelope: manifest, now: time, checkpoint: state, policy: policy)
            let record = try CheckpointRecord(result.authenticatedCheckpoint, now: time)
            try save(RotatingRecord(authorization: authorization, acceptedAt: accepted, observedAt: time, manifest: record), dir: dir)
            return result
        }
    }
    func withCurrent<T>(_ candidate: VerifiedRelease, now: Int64, _ body: () throws -> T) throws -> T {
        try store.withLock { dir in
            let r = try load(dir)
            let time = try r.effectiveTime(now)
            let historical = try r.historicalProof(authority)
            let proof = try authority.verify(envelope: r.authorization, now: time, previous: historical.checkpoint)
            guard let manifest = r.manifest, try manifest.checkpoint() == candidate.checkpoint,
                  proof.contains(candidate.checkpoint), candidate.isFresh(at: time) else { throw UpdateError.replayedManifest }
            let activePolicy = try proof.activePolicy(checkpoint: .loaded(candidate.checkpoint), policy: policy)
            try activePolicy.revalidate(candidate, now: time)
            try save(RotatingRecord(authorization: r.authorization, acceptedAt: r.acceptedAt, observedAt: time,
                                    manifest: try CheckpointRecord(candidate.checkpoint, now: time)), dir: dir)
            return try body()
        }
    }
}
