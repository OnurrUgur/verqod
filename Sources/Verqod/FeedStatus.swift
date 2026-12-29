import Foundation

/// How long a feed is still valid. Checked with the public root key only, so it
/// can run every day on any machine.
package struct FeedStatus: Codable, Equatable, Sendable {
    package let version: String, build: UInt64
    package let manifestExpires: String, authorizationExpires: String
    package let manifestsLeft: UInt64
    /// What the publisher has to do. Empty while everything is fine.
    package let problems: [String]

    package static func folder(_ feed: URL, rootPublicKey: String, warnDays: Int, now: Date = Date()) throws -> FeedStatus {
        func read(_ name: String) throws -> Data {
            guard let data = try? Data(contentsOf: feed.appendingPathComponent(name)) else { throw FeedError.refused("\(name) is missing in the feed folder.") }
            return data
        }
        return try inspect(authorization: read(FeedSigner.authorizationName), manifest: read(FeedSigner.manifestName), rootPublicKey: rootPublicKey, warnDays: warnDays, now: now)
    }

    /// Downloads the two public files with the rules that the app follows.
    package static func published(_ plan: SealingPlan, warnDays: Int, now: Date = Date()) async throws -> FeedStatus {
        func fetch(_ name: String) async throws -> Data {
            do { return try await NativeTransport.fetch(spec: DownloadSpec(endpoint: plan.metadataBase + name, maximumBytes: 96 * 1024, expectedBytes: nil, redirectHosts: [])) }
            catch { throw FeedError.refused("\(plan.metadataBase + name) can't be downloaded the way the app does it (\(error)). Installed apps find no updates.") }
        }
        return try inspect(authorization: await fetch(FeedSigner.authorizationName), manifest: await fetch(FeedSigner.manifestName),
                           rootPublicKey: plan.rootPublicKey, warnDays: warnDays, now: now)
    }

    static func inspect(authorization: Data, manifest: Data, rootPublicKey: String, warnDays: Int, now: Date) throws -> FeedStatus {
        guard let root = Data(base64Encoded: rootPublicKey) else { throw FeedError.refused("The root public key is not the Base64 text that verqod keygen printed.") }
        let terms: KeyAuthorization, release: ReleaseManifest
        do {
            terms = try JSONDecoder().decode(KeyAuthorization.self, from: JSONDecoder().decode(SignedEnvelope.self, from: authorization).payload)
            // Signatures first. The dates are judged below, so that an ended feed gets a useful answer.
            let grant = try RootKeyAuthority(product: terms.product, rootPublicKey: root, minimumEpoch: 1, minimumSequence: 1)
                .verifyHistorical(envelope: authorization, acceptedAt: terms.issuedAt)
            _ = try grant.historicalManifest(manifest)
            release = try JSONDecoder().decode(ReleaseManifest.self, from: JSONDecoder().decode(SignedEnvelope.self, from: manifest).payload)
        } catch { throw FeedError.refused("The two feed files don't belong together, or this root key did not sign them. Installed apps would refuse them.") }

        let time = Int64(now.timeIntervalSince1970), left = terms.maximumSequence - release.sequence
        var problems: [String] = []
        func check(_ name: String, _ end: Int64, _ action: String) {
            let days = (end - time) / FeedSigner.day
            if end <= time { problems.append("The \(name) has ended, so installed apps find no updates. \(action)") }
            else if end - time < Int64(warnDays) * FeedSigner.day { problems.append("The \(name) ends in \(days) day\(days == 1 ? "" : "s"). \(action)") }
        }
        if max(terms.issuedAt, release.issuedAt) > time + 300 { problems.append("The feed was signed with a clock that was ahead. Installed apps refuse it for now.") }
        check("manifest", release.expiresAt, "Run verqod renew and upload both files.")
        check("authorization", terms.expiresAt, "Run verqod authorize with the root key, then verqod renew, and upload both files.")
        if left < 10 { problems.append("The authorization allows only \(left) more manifests. Run verqod authorize with the root key.") }
        return FeedStatus(version: release.version, build: release.build, manifestExpires: FeedSigner.text(release.expiresAt),
                          authorizationExpires: FeedSigner.text(terms.expiresAt), manifestsLeft: left, problems: problems)
    }
}
