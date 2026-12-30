import Foundation
import Darwin

/// Only original signed bytes are stored as recovery evidence; never promote
/// a file's unsigned asserted sequence/digest. This type confers no authority
/// until both signatures have been checked.
struct SignedAnchorEvidence: Codable {
    let authorizationEnvelope: Data
    let manifestEnvelope: Data?
}

struct ProtectedAnchorSnapshot: Codable, Equatable {
    let schema: Int
    let rootID: String
    let product: String
    let channel: String
    let epoch: UInt64
    let authorizationDigest: String
    let minimumSequence: UInt64
    let maximumSequence: UInt64
    let sequence: UInt64
    let manifestDigest: String?
    let timeFloor: Int64

    fileprivate var wellFormed: Bool {
        func digest(_ value: String) -> Bool {
            value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
        return schema == 1 && digest(rootID) && isSafeProduct(product) &&
            channel.utf8.elementsEqual("stable".utf8) && epoch > 0 && digest(authorizationDigest) &&
            minimumSequence > 0 && maximumSequence >= minimumSequence &&
            maximumSequence - minimumSequence < 1000 && sequence >= minimumSequence && sequence <= maximumSequence &&
            (manifestDigest.map(digest) ?? (sequence == minimumSequence)) &&
            (1...4_102_444_800).contains(timeFloor)
    }
    fileprivate func withTimeFloor(_ value: Int64) -> Self {
        Self(schema: schema, rootID: rootID, product: product, channel: channel, epoch: epoch,
             authorizationDigest: authorizationDigest, minimumSequence: minimumSequence,
             maximumSequence: maximumSequence, sequence: sequence, manifestDigest: manifestDigest,
             timeFloor: value)
    }
    func permitsReplacement(_ next: Self) -> Bool {
        guard wellFormed, next.wellFormed, next.rootID == rootID,
              next.product.utf8.elementsEqual(product.utf8), next.channel.utf8.elementsEqual(channel.utf8),
              next.epoch >= epoch, next.timeFloor >= timeFloor else { return false }
        if next == self { return true }
        // The exact previously authenticated checkpoint may advance only its
        // protected observed-time floor. No version, digest or authorizer change.
        if next == withTimeFloor(next.timeFloor) { return true }
        if next.epoch > epoch { return next.minimumSequence > maximumSequence }
        return next.authorizationDigest == authorizationDigest &&
            next.minimumSequence == minimumSequence && next.maximumSequence == maximumSequence &&
            next.sequence >= sequence && next.manifestDigest != nil &&
            (next.sequence > sequence || manifestDigest == nil)
    }
    func bytes() throws -> Data {
        guard wellFormed else { throw UpdateError.checkpointUnavailable }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(self)
        guard data.count <= 1024 else { throw UpdateError.checkpointUnavailable }
        return data
    }
    static func load(_ data: Data) throws -> Self {
        guard !data.isEmpty, data.count <= 1024,
              let record = try? JSONDecoder().decode(Self.self, from: data),
              (try? record.bytes()) == data else { throw UpdateError.checkpointUnavailable }
        return record
    }
}
enum AnchorDecision: Equatable {
    /// Explicit user provisioning, never initialize from absence.
    case unprovisioned
    /// Fail closed; cannot trust a missing/corrupt/conflicting side.
    case blocked
    /// Evidence and protected snapshot agree; current validity/install gate still required.
    case ready
    /// Verified strictly advancing evidence; must CAS/read-back protected state first.
    case promote(Data)
}

/// Pure historical reconciliation only. This does NOT write to a protected
/// store, allow current installs, perform real provisioning, or supply the
/// authenticity of a caller's alleged protected bytes. The eventual signed
/// helper must own the actual backend and read under its operation lease.
enum AnchorReconciler {
    static func verify(evidence: SignedAnchorEvidence, authority: RootKeyAuthority,
                       policy: (Data, UInt64, CheckpointState) throws -> UpdatePolicy) throws -> ProtectedAnchorSnapshot {
        guard !evidence.authorizationEnvelope.isEmpty, evidence.authorizationEnvelope.count <= 8192,
              let wrapped = try? JSONDecoder().decode(SignedEnvelope.self, from: evidence.authorizationEnvelope),
              wrapped.payload.count <= 4096,
              let auth = try? JSONDecoder().decode(KeyAuthorization.self, from: wrapped.payload) else { throw UpdateError.invalidManifest }
        // Use the *signed* issuedAt for historical signature validation, not
        // mutable timestamps from an unprotected filesystem record.
        let proof = try authority.verifyHistorical(envelope: evidence.authorizationEnvelope, acceptedAt: auth.issuedAt)
        var sequence = auth.minimumSequence
        var digest: String?
        var time = auth.issuedAt
        if let bytes = evidence.manifestEnvelope {
            let (checkpoint, issuedAt) = try proof.historicalManifest(bytes)
            sequence = checkpoint.sequence
            digest = checkpoint.payloadSHA256
            time = issuedAt
        }
        let r = ProtectedAnchorSnapshot(schema: 1, rootID: proof.checkpoint.rootID, product: auth.product, channel: auth.channel,
            epoch: auth.epoch, authorizationDigest: proof.checkpoint.payloadDigest,
            minimumSequence: auth.minimumSequence, maximumSequence: auth.maximumSequence,
            sequence: sequence, manifestDigest: digest, timeFloor: time)
        _ = try r.bytes()
        return r
    }
    static func reconcile(protected: Data?, evidence: SignedAnchorEvidence?, authority: RootKeyAuthority,
                          policy: (Data, UInt64, CheckpointState) throws -> UpdatePolicy) throws -> AnchorDecision {
        if protected == nil && evidence == nil { return .unprovisioned }
        guard let protected, let evidence,
              let prior = try? ProtectedAnchorSnapshot.load(protected),
              let current = try? verify(evidence: evidence, authority: authority, policy: policy) else { return .blocked }
        guard current.rootID == prior.rootID, current.product.utf8.elementsEqual(prior.product.utf8),
              current.channel.utf8.elementsEqual(prior.channel.utf8),
              current.epoch >= prior.epoch else { return .blocked }
        // Anchor time floor must never decrease, but a pre-signed higher
        // epoch (or sequence) must not be blocked by a compromised old key.
        let raised = current.withTimeFloor(max(prior.timeFloor, current.timeFloor))
        if raised == prior { return .ready }
        if current.epoch == prior.epoch {
            guard current.authorizationDigest == prior.authorizationDigest,
                  current.minimumSequence == prior.minimumSequence, current.maximumSequence == prior.maximumSequence,
                  current.sequence >= prior.sequence,
                  current.manifestDigest != nil,
                  current.sequence > prior.sequence || prior.manifestDigest == nil else { return .blocked }
        } else {
            guard current.minimumSequence > prior.maximumSequence else { return .blocked }
        }
        return .promote(try raised.bytes())
    }
}
protocol AnchorBackend: AnyObject {
    func read() throws -> Data?
    func replace(expected: Data?, with value: Data) throws
}
/// Fixture-tested orchestration of file write-ahead and protected CAS. Backend
/// here is an injected test implementation, not an entitlement-protected
/// Keychain backend. Both reconciliation and action happen under one lock.
struct ProtectedAnchorCoordinator {
    private let store: PersistentCheckpointStore
    private let authority: RootKeyAuthority
    private let backend: AnchorBackend
    private let policy: (Data, UInt64, CheckpointState) throws -> UpdatePolicy
    private static let limit = 160 * 1024
    init(directory: URL, authority: RootKeyAuthority, backend: AnchorBackend,
         policy: @escaping (Data, UInt64, CheckpointState) throws -> UpdatePolicy) {
        self.store = PersistentCheckpointStore(directory: directory)
        self.authority = authority; self.backend = backend; self.policy = policy
    }
    /// Read-only classification. Does not provision, repair, promote or
    /// advance even a verified pending floor. Normal check reconciles again.
    func status()->VerqodCheckpointStatus {
        do {
            let stored=try backend.read()
            var node=stat()
            if lstat(store.directory.path,&node) != 0 {
                guard errno==ENOENT else{return .unavailable}
                return stored==nil ? .unprovisioned:.repairRequired
            }
            guard node.st_mode&S_IFMT==S_IFDIR,node.st_uid==geteuid(),node.st_mode&0o7777==0o700 else{return .unavailable}
            guard let stored else {
                // Keychain items of this kind stay on one Mac. A folder that
                // came from another Mac needs setup again, like a new install.
                return .unprovisioned
            }
            _=try ProtectedAnchorSnapshot.load(stored)
            let lock=store.directory.appendingPathComponent("checkpoint.lock")
            if lstat(lock.path,&node) != 0 {return errno==ENOENT ? .repairRequired:.unavailable}
            return try store.withLock { dir in
                try confirm(stored)
                guard let evidence=try readEvidenceForRepair(dir) else{return .repairRequired}
                switch try AnchorReconciler.reconcile(protected:stored,evidence:evidence,authority:authority,policy:policy) {
                case .ready,.promote:return .ready
                case .blocked,.unprovisioned:return .repairRequired
                }
            }
        }catch{return .unavailable}
    }
    private func bytes(_ evidence: SignedAnchorEvidence) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let b = try encoder.encode(evidence)
        guard b.count <= Self.limit else { throw UpdateError.checkpointUnavailable }
        return b
    }
    private func readEvidence(_ dir: Int32) throws -> SignedAnchorEvidence {
        let b = try store.readBytes(dir, maximum: Self.limit)
        guard let e = try? JSONDecoder().decode(SignedAnchorEvidence.self, from: b),
              (try? bytes(e)) == b else { throw UpdateError.checkpointUnavailable }
        return e
    }
    private func readEvidenceForRepair(_ dir: Int32) throws -> SignedAnchorEvidence? {
        // Successfully read malformed bytes are repairable if the protected
        // anchor and supplied signatures agree. Actual read/identity errors
        // propagate, never discarding potentially pending signed evidence.
        guard let b = try store.readBytesIfPresent(dir, maximum: Self.limit) else { return nil }
        guard let e = try? JSONDecoder().decode(SignedAnchorEvidence.self, from: b),
              (try? bytes(e)) == b else { return nil }
        return e
    }
    private func confirm(_ expected: Data) throws {
        guard try backend.read() == expected else { throw UpdateError.checkpointUnavailable }
    }
    private func recover(_ dir: Int32, now: Int64) throws -> (SignedAnchorEvidence, ProtectedAnchorSnapshot, Data) {
        guard (1...4_102_444_800).contains(now) else { throw UpdateError.invalidValidity }
        let evidence = try readEvidence(dir)
        guard let stored = try backend.read() else { throw UpdateError.checkpointUnavailable }
        switch try AnchorReconciler.reconcile(protected: stored, evidence: evidence, authority: authority, policy: policy) {
        case .ready:
            try confirm(stored)
            return (evidence, try ProtectedAnchorSnapshot.load(stored), stored)
        case .promote(let next):
            guard try ProtectedAnchorSnapshot.load(next).timeFloor <= now + 300 else { throw UpdateError.invalidValidity }
            try backend.replace(expected: stored, with: next)
            try confirm(next)
            return (evidence, try ProtectedAnchorSnapshot.load(next), next)
        case .blocked, .unprovisioned: throw UpdateError.checkpointUnavailable
        }
    }
    private func persist(_ evidence: SignedAnchorEvidence, previous: Data, dir: Int32, now: Int64) throws -> Data {
        try confirm(previous)
        switch try AnchorReconciler.reconcile(protected: previous, evidence: evidence, authority: authority, policy: policy) {
        case .ready: return previous
        case .promote(let next):
            guard (1...4_102_444_800).contains(now), try ProtectedAnchorSnapshot.load(next).timeFloor <= now + 300 else { throw UpdateError.invalidValidity }
            // Durable evidence first; if CAS fails, do not return availability.
            // A later read only promotes signed evidence after reconciliation.
            try store.writeBytes(bytes(evidence), dir: dir, maximum: Self.limit)
            try backend.replace(expected: previous, with: next)
            try confirm(next)
            return next
        case .blocked, .unprovisioned: throw UpdateError.replayedManifest
        }
    }
    private func currentTime(_ now: Int64, anchor: ProtectedAnchorSnapshot) throws -> Int64 {
        guard (1...4_102_444_800).contains(now), now >= anchor.timeFloor - 300 else { throw UpdateError.invalidValidity }
        return max(now, anchor.timeFloor)
    }
    /// Only after a current full verification, record the monotonic observed
    /// wall clock in the protected record. A bad future local clock can cause
    /// safe denial until corrected; it must not silently re-enable expiry.
    private func observe(_ previous: Data, now: Int64) throws {
        let anchor = try ProtectedAnchorSnapshot.load(previous)
        let time = try currentTime(now, anchor: anchor)
        let next = try anchor.withTimeFloor(time).bytes()
        try confirm(previous)
        if next != previous {
            try backend.replace(expected: previous, with: next)
            try confirm(next)
        }
    }
    /// Before a fresh directory is ever created, independently validate
    /// current signed authorization and literal protected absence.
    func prevalidateProvisioning(authorization:Data,now:Int64)throws {
        let proof=try authority.verify(envelope:authorization,now:now,previous:nil)
        _=try proof.activePolicy(checkpoint:.firstUse,policy:policy)
        guard try backend.read()==nil else{throw UpdateError.checkpointUnavailable}
    }
    /// Signed evidence from the Mac this folder was copied from. It can only
    /// raise what a first setup would accept, never lower it.
    private func carriedFloor(_ dir:Int32)throws->ProtectedAnchorSnapshot {
        try AnchorReconciler.verify(evidence:readEvidence(dir),authority:authority,policy:policy)
    }
    /// First setup on a Mac to which the app's folder was copied. The feed must
    /// be current and at least as new as the copied evidence. Without that
    /// folder the same user could run a plain first setup, so this adds no way
    /// around the protection; it only refuses more.
    func provisionAfterMigration(authorization:Data,manifest:Data,now:Int64)throws {
        try store.withLock(repair:true) { dir in
            guard try backend.read()==nil else{throw UpdateError.checkpointUnavailable}
            let floor=try? carriedFloor(dir)
            let effective=max(now,floor?.timeFloor ?? 0)
            guard effective<=now+300 else{throw UpdateError.invalidValidity}
            let grant=try authority.verify(envelope:authorization,now:effective,previous:nil)
            _=try grant.verifyRelease(envelope:manifest,now:effective,checkpoint:.firstUse,policy:policy)
            let live=SignedAnchorEvidence(authorizationEnvelope:authorization,manifestEnvelope:manifest)
            // Evidence that nobody signed says nothing; deleting it would do the same.
            if let floor {
                switch try AnchorReconciler.reconcile(protected:floor.bytes(),evidence:live,authority:authority,policy:policy) {
                case .ready,.promote:break
                case .blocked,.unprovisioned:throw UpdateError.replayedManifest
                }
            }
            let verified=try AnchorReconciler.verify(evidence:live,authority:authority,policy:policy)
            let snapshot=try verified.withTimeFloor(max(verified.timeFloor,effective)).bytes()
            // Protected first. If this stops before the file is written, the
            // older file no longer matches and the user is asked to repair it.
            try backend.replace(expected:nil,with:snapshot)
            try confirm(snapshot)
            try store.writeBytes(bytes(live),dir:dir,maximum:Self.limit)
            try confirm(snapshot)
        }
    }
    /// Production first use commits authenticated protected state before
    /// creating Anchor/lock on disk. A crash after the protected CAS can
    /// reconstruct exactly that signed initial evidence; a failed CAS leaves
    /// no ambiguous filesystem first-use marker.
    func provisionProtectedFirst(authorization:Data,now:Int64)throws {
        guard status() == .unprovisioned else{throw UpdateError.checkpointUnavailable}
        let parent=store.directory.deletingLastPathComponent()
        var node=stat(),anchorNode=stat()
        guard store.directory.lastPathComponent=="Anchor",
              parent.path==parent.resolvingSymlinksInPath().standardizedFileURL.path,
              lstat(parent.path,&node)==0,node.st_mode&S_IFMT==S_IFDIR,node.st_uid==geteuid(),node.st_mode&0o7777==0o700,
              lstat(store.directory.path,&anchorNode) != 0,errno==ENOENT else{throw UpdateError.checkpointUnavailable}
        try prevalidateProvisioning(authorization:authorization,now:now)
        let initial=SignedAnchorEvidence(authorizationEnvelope:authorization,manifestEnvelope:nil)
        let verified=try AnchorReconciler.verify(evidence:initial,authority:authority,policy:policy)
        let snapshot=try verified.withTimeFloor(max(verified.timeFloor,now)).bytes()
        guard try backend.read()==nil else{throw UpdateError.checkpointUnavailable}
        try backend.replace(expected:nil,with:snapshot)
        try confirm(snapshot)
        try resumeProvisioning(authorization:authorization,now:now)
    }

    func provision(authorization: Data, now: Int64) throws {
        let proof = try authority.verify(envelope: authorization, now: now, previous: nil)
        _ = try proof.activePolicy(checkpoint: .firstUse, policy: policy)
        let initial = SignedAnchorEvidence(authorizationEnvelope: authorization, manifestEnvelope: nil)
        let verified = try AnchorReconciler.verify(evidence: initial, authority: authority, policy: policy)
        let snapshot = try verified.withTimeFloor(max(verified.timeFloor, now)).bytes()
        // Fail before creating any filesystem marker on an initial backend
        // read error. Exclusive marker and protected CAS still decide first use.
        guard try backend.read() == nil else { throw UpdateError.checkpointUnavailable }
        try store.withLock(provision: true) { dir in
            guard try backend.read() == nil else { throw UpdateError.checkpointUnavailable }
            // Protected anchor first. If interrupted after the CAS commits,
            // explicit resume can reconstruct exact authenticated evidence.
            try backend.replace(expected: nil, with: snapshot)
            try confirm(snapshot)
            try store.writeBytes(bytes(initial), dir: dir, provision: true, maximum: Self.limit)
            try confirm(snapshot)
        }
    }
    /// Explicitly resume only an existing authenticated initial protected
    /// authorization. Never provision an absent anchor or retire a pending
    /// authenticated advance. No implicit recovery from a missing anchor.
    func resumeProvisioning(authorization: Data, now: Int64) throws {
        guard let stored = try backend.read() else { throw UpdateError.checkpointUnavailable }
        let anchor = try ProtectedAnchorSnapshot.load(stored)
        guard anchor.manifestDigest == nil, anchor.sequence == anchor.minimumSequence else { throw UpdateError.invalidTransition }
        _=try currentTime(now,anchor:anchor)
        // This restores exact previously accepted signed evidence, not a new
        // grant. Expiration must not destroy the ability to reconstruct it.
        // Current check/install still verifies fresh authorization separately.
        let incoming = SignedAnchorEvidence(authorizationEnvelope: authorization, manifestEnvelope: nil)
        guard try AnchorReconciler.reconcile(protected: stored, evidence: incoming, authority: authority, policy: policy) == .ready
              else { throw UpdateError.replayedManifest }
        try store.withLock(repair: true) { dir in
            try confirm(stored)
            if let existing = try readEvidenceForRepair(dir) {
                switch try AnchorReconciler.reconcile(protected: stored, evidence: existing, authority: authority, policy: policy) {
                case .ready: try confirm(stored); return
                case .promote: throw UpdateError.invalidTransition
                case .blocked, .unprovisioned: break
                }
            }
            try confirm(stored)
            try store.writeBytes(bytes(incoming), dir: dir, maximum: Self.limit)
            try confirm(stored)
        }
    }
    func check(authorization: Data, manifest: Data, now: Int64) throws -> UpdateAvailability {
        try store.withLock { dir in
            let (previousEvidence, previousAnchor, stored) = try recover(dir, now: now)
            let time = try currentTime(now, anchor: previousAnchor)
            let authorizationProof = try authority.verify(envelope: authorization, now: time, previous: nil)
            let authorizationEvidence = SignedAnchorEvidence(authorizationEnvelope: authorization, manifestEnvelope: nil)
            var current = stored
            var state: CheckpointState = .firstUse
            if authorizationProof.checkpoint.epoch == previousAnchor.epoch {
                guard authorizationProof.checkpoint.payloadDigest == previousAnchor.authorizationDigest else { throw UpdateError.replayedManifest }
                if let saved = previousEvidence.manifestEnvelope {
                    let envelope = try JSONDecoder().decode(SignedEnvelope.self, from: saved)
                    guard let digest = previousAnchor.manifestDigest else { throw UpdateError.checkpointUnavailable }
                    state = .loaded(try ManifestCheckpoint(sequence: previousAnchor.sequence, payloadSHA256: digest,
                        product: previousAnchor.product, channel: previousAnchor.channel, keyID: envelope.keyID))
                }
            } else {
                // Authenticate the new root authorization before retiring old
                // signer; persists even if its manifest later fails verification.
                _ = try authorizationProof.activePolicy(checkpoint: .firstUse, policy: policy)
                current = try persist(authorizationEvidence, previous: stored, dir: dir, now: now)
            }
            let result = try authorizationProof.verifyRelease(envelope: manifest, now: time, checkpoint: state, policy: policy)
            let next = SignedAnchorEvidence(authorizationEnvelope: authorization, manifestEnvelope: manifest)
            let accepted = try persist(next, previous: current, dir: dir, now: now)
            try observe(accepted, now: now)
            return result
        }
    }
    /// Read-only authorization after manual reinstall. Exact fresh signed
    /// manifest must describe the installed notarized bundle and be no older
    /// than the present authenticated protected checkpoint. No journal claims,
    /// resets, promotions, or mutations are trusted in this operation.
    func confirmManualRecovery(authorization:Data,manifest:Data,installed:ApplicationBundlePolicy,
                               minimumLaunchableBuild:UInt64,now:Int64)throws {
        guard installed.build>=minimumLaunchableBuild,(1...4_102_444_800).contains(now) else{throw UpdateError.invalidValidity}
        try store.withLock { dir in
            guard let stored=try backend.read() else{throw UpdateError.checkpointUnavailable}
            let saved=try readEvidence(dir)
            let baseline:Data
            // A durable, authenticated pending advance is the effective
            // floor even if its protected CAS was interrupted. Treat it as
            // read-only reconciliation evidence; never perform the CAS or
            // allow a supplied manifest to skip back to the old floor.
            switch try AnchorReconciler.reconcile(protected:stored,evidence:saved,authority:authority,policy:policy) {
            case .ready:baseline=stored
            case .promote(let next):
                guard try ProtectedAnchorSnapshot.load(next).timeFloor<=now+300 else{throw UpdateError.invalidValidity}
                baseline=next
            case .blocked,.unprovisioned:throw UpdateError.checkpointUnavailable
            }
            let previous=try ProtectedAnchorSnapshot.load(baseline)
            let effective=try currentTime(now,anchor:previous)
            let grant=try authority.verify(envelope:authorization,now:effective,previous:nil)
            _=try grant.verifyRelease(envelope:manifest,now:effective,checkpoint:.firstUse,policy:policy)
            let supplied=SignedAnchorEvidence(authorizationEnvelope:authorization,manifestEnvelope:manifest)
            let decision=try AnchorReconciler.reconcile(protected:baseline,evidence:supplied,authority:authority,policy:policy)
            switch decision {
            case .ready:break
            case .promote(let next):
                guard try ProtectedAnchorSnapshot.load(next).timeFloor<=now+300 else{throw UpdateError.invalidValidity}
            case .blocked,.unprovisioned:throw UpdateError.replayedManifest
            }
            let envelope=try JSONDecoder().decode(SignedEnvelope.self,from:manifest)
            let signed=try JSONDecoder().decode(ReleaseManifest.self,from:envelope.payload)
            guard signed.product==installed.bundleID,signed.build==installed.build,signed.version==installed.version
                else{throw UpdateError.invalidValidity}
            if let previousBytes=saved.manifestEnvelope {
                let previousEnvelope=try JSONDecoder().decode(SignedEnvelope.self,from:previousBytes)
                let priorRelease=try JSONDecoder().decode(ReleaseManifest.self,from:previousEnvelope.payload)
                guard installed.build>=priorRelease.build,
                      try StableVersion(installed.version)>=StableVersion(priorRelease.version) else{throw UpdateError.invalidValidity}
            }
            try confirm(stored)
        }
    }

    /// Explicit repair path for a damaged or rolled-back evidence file. The
    /// protected record is authoritative and MUST already exist. A verified
    /// pending advance must use normal recovery, never be skipped by repair.
    /// Not a first-use or anchor-reset operation.
    func repairEvidence(authorization: Data, manifest: Data, now: Int64) throws -> UpdateAvailability {
        guard let stored = try backend.read() else { throw UpdateError.checkpointUnavailable }
        let anchor = try ProtectedAnchorSnapshot.load(stored)
        let time = try currentTime(now, anchor: anchor)
        let proof = try authority.verify(envelope: authorization, now: time, previous: nil)
        let incoming = SignedAnchorEvidence(authorizationEnvelope: authorization, manifestEnvelope: manifest)
        // Authenticate before recreating any missing unprotected disk path.
        let result = try proof.verifyRelease(envelope: manifest, now: time, checkpoint: .firstUse, policy: policy)
        let decision = try AnchorReconciler.reconcile(protected: stored, evidence: incoming, authority: authority, policy: policy)
        guard decision != .blocked, decision != .unprovisioned else { throw UpdateError.replayedManifest }
        return try store.withLock(repair: true) { dir in
            try confirm(stored)
            if let existing = try readEvidenceForRepair(dir) {
                let existingDecision = try AnchorReconciler.reconcile(protected: stored, evidence: existing,
                    authority: authority, policy: policy)
                if case .promote = existingDecision { throw UpdateError.checkpointUnavailable }
            }
            let accepted: Data
            switch decision {
            case .ready:
                // Restore exact canonical signed evidence, not a lower anchor.
                try confirm(stored)
                try store.writeBytes(bytes(incoming), dir: dir, maximum: Self.limit)
                try confirm(stored)
                accepted = stored
            case .promote:
                accepted = try persist(incoming, previous: stored, dir: dir, now: now)
            case .blocked, .unprovisioned:
                throw UpdateError.replayedManifest
            }
            try observe(accepted, now: now)
            return result
        }
    }
    func withCurrent<T>(_ candidate: VerifiedRelease, now: Int64, _ body: () throws -> T) throws -> T {
        try store.withLock { dir in
            let (evidence, anchor, stored) = try recover(dir, now: now)
            let time = try currentTime(now, anchor: anchor)
            guard let manifest = evidence.manifestEnvelope, anchor.manifestDigest == candidate.checkpoint.payloadSHA256,
                  anchor.sequence == candidate.checkpoint.sequence else { throw UpdateError.replayedManifest }
            let proof = try authority.verify(envelope: evidence.authorizationEnvelope, now: time, previous: nil)
            guard case .available(let fresh) = try proof.verifyRelease(envelope: manifest, now: time, checkpoint: .loaded(candidate.checkpoint), policy: policy),
                  fresh.checkpoint == candidate.checkpoint else { throw UpdateError.invalidTransition }
            let active = try proof.activePolicy(checkpoint: .loaded(candidate.checkpoint), policy: policy)
            try active.revalidate(candidate, now: time)
            try observe(stored, now: now)
            return try body()
        }
    }
}
