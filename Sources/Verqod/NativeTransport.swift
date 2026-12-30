import Foundation

/// Phase-2A experiment, not exposed as a production updater API. No credentials or global session state.
enum TransportError: Error, Equatable {
    case invalidEndpoint, invalidResponse, sizeLimit, lengthMismatch, network, cancelled, storage
}

struct DownloadSpec: Sendable {
    let endpoint: URL
    let maximumBytes: Int
    let expectedBytes: Int?
    let redirectHosts: Set<String>

    init(endpoint: String, maximumBytes: Int, expectedBytes: Int?, redirectHosts: Set<String>) throws {
        guard let components = URLComponents(string: endpoint), let url = components.url,
              components.string == endpoint, url.absoluteString == endpoint,
              Self.safeHTTPS(url, permitQuery: false),
              maximumBytes > 0, maximumBytes <= ArchiveLimits.ceiling,
              expectedBytes.map({ $0 > 0 && $0 <= maximumBytes }) ?? true,
              redirectHosts.count <= 8, redirectHosts.allSatisfy(isCanonicalDNSHost) else { throw TransportError.invalidEndpoint }
        self.endpoint = url; self.maximumBytes = maximumBytes; self.expectedBytes = expectedBytes; self.redirectHosts = redirectHosts
    }

    private static func safeHTTPS(_ url: URL, permitQuery: Bool) -> Bool {
        guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false), c.scheme == "https", let host = c.host,
              isCanonicalDNSHost(host), c.percentEncodedHost == host, c.user == nil, c.password == nil, c.port == nil,
              c.fragment == nil, permitQuery || c.query == nil, c.percentEncodedPath.hasPrefix("/"),
              c.percentEncodedPath.utf8.count <= 4096, url.absoluteString.utf8.count <= 16384 else { return false }
        guard !c.percentEncodedPath.contains("%"), !c.percentEncodedPath.contains("\\"), !c.percentEncodedPath.contains("//"),
              c.percentEncodedPath.split(separator: "/").allSatisfy({ $0 != "." && $0 != ".." }) else { return false }
        if let query = c.percentEncodedQuery {
            let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?%".utf8)
            let raw = Array(query.utf8)
            guard raw.allSatisfy({ allowed.contains($0) }) else { return false }
            var i = 0
            while i < raw.count {
                if raw[i] == 37 {
                    guard i + 2 < raw.count, let decoded = UInt8(String(decoding: raw[(i+1)...(i+2)], as: UTF8.self), radix: 16), decoded >= 32, decoded != 127 else { return false }
                    i += 3
                } else { i += 1 }
            }
        }
        return true
    }

    /// GitHub latest/download first redirects to the same repository's tagged
    /// asset, then to the exact release asset CDN. Never follow generic GitHub
    /// redirects, change the asset filename/repository, or follow a CDN again.
    private static func githubReleaseAsset(_ url:URL)->(owner:String,repo:String,name:String,latest:Bool)? {
        guard url.host=="github.com",url.query==nil else{return nil}
        let p=url.path.split(separator:"/").map(String.init)
        guard p.count==6,p[2]=="releases" else{return nil}
        let latest=p[3]=="latest" && p[4]=="download"
        let tagged=p[3]=="download" && p[4] != "latest"
        guard latest || tagged else{return nil}
        return (p[0],p[1],p[5],latest)
    }

    private static func githubCDNAsset(_ url:URL)->Bool {
        let segments=url.path.split(separator:"/",omittingEmptySubsequences:true).map(String.init)
        let base="github-production-release-asset"
        guard segments.count==3,let repo=UInt64(segments[1]),repo>0,String(repo)==segments[1],
              let object=UUID(uuidString:segments[2]),object.uuidString.lowercased()==segments[2] else{return false}
        if segments[0]==base{return true}
        guard segments[0].hasPrefix(base+"-") else{return false}
        let suffix=segments[0].dropFirst(base.count+1)
        return suffix.utf8.count==6 && suffix.utf8.allSatisfy{(48...57).contains($0)||(97...102).contains($0)}
    }
    func permitsRedirect(_ url: URL, count: Int, from:URL?=nil) -> Bool {
        guard count > 0, count <= 3, Self.safeHTTPS(url, permitQuery: true), let host = url.host else { return false }
        if let initial=Self.githubReleaseAsset(endpoint) {
            guard count<=2,from == nil || from?.host=="github.com" else{return false}
            if host=="github.com" {
                guard count==1,initial.latest,let target=Self.githubReleaseAsset(url),!target.latest else{return false}
                return target.owner==initial.owner && target.repo==initial.repo && target.name==initial.name
            }
            return redirectHosts.contains(host) && host=="release-assets.githubusercontent.com" && Self.githubCDNAsset(url)
        }
        // Non-GitHub distribution is still restricted to explicitly compiled
        // HTTPS hosts; an arbitrary GitHub CDN rule cannot enable itself.
        return redirectHosts.contains(host)
    }

    static func request(_ url: URL) -> URLRequest {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = "GET"
        request.httpShouldHandleCookies = false
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        return request
    }
}

private final class RedirectGuard: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let spec: DownloadSpec
    private let lock = NSLock()
    private var count = 0
    private var lastApprovedURL: URL?
    private var rejected = false
    init(spec: DownloadSpec) { self.spec = spec }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        lock.lock()
        count += 1
        let previous=lastApprovedURL ?? spec.endpoint
        guard !rejected, [301, 302, 303, 307, 308].contains(response.statusCode), let url = request.url,
              let origin=response.url,origin.absoluteString.utf8.elementsEqual(previous.absoluteString.utf8),
              spec.permitsRedirect(url, count: count,from:origin) else { rejected = true; lock.unlock(); completionHandler(nil); return }
        lastApprovedURL = url
        lock.unlock()
        // Do not forward any old headers, cookies or credentials to a redirected asset host.
        completionHandler(DownloadSpec.request(url))
    }
    func acceptsResponseURL(_ url: URL) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !rejected else { return false }
        if count == 0 { return url.absoluteString.utf8.elementsEqual(spec.endpoint.absoluteString.utf8) }
        guard (1...3).contains(count), let last = lastApprovedURL else { return false }
        return url.absoluteString.utf8.elementsEqual(last.absoluteString.utf8)
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }
}

enum NativeTransport {
    static func configuration(protocolClasses: [AnyClass]? = nil,maximumBytes:Int=96*1024) -> URLSessionConfiguration {
        let c = URLSessionConfiguration.ephemeral
        c.httpCookieStorage = nil; c.httpShouldSetCookies = false; c.urlCredentialStorage = nil; c.urlCache = nil
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        c.timeoutIntervalForRequest = 15
        // Bound total duration but permit larger signed assets on modest
        // connections (~128 KiB/s), without weakening the request idle limit.
        c.timeoutIntervalForResource = max(60,min(18_000,30+Double(maximumBytes)/(128*1024)))
        c.tlsMinimumSupportedProtocolVersion = .TLSv12
        if let protocolClasses { c.protocolClasses = protocolClasses } // test injection only
        return c
    }

    static func fetchManifest(spec: DownloadSpec, policy: UpdatePolicy, protocolClasses: [AnyClass]? = nil) async throws -> Data {
        guard policy.canCheck else { throw UpdateError.unsupportedBuild }
        guard spec.maximumBytes <= 96 * 1024, spec.redirectHosts.isEmpty else { throw TransportError.invalidEndpoint }
        return try await fetch(spec: spec, protocolClasses: protocolClasses)
    }

    static func fetchVerifiedManifest(spec: DownloadSpec, policy: UpdatePolicy, clock: @Sendable () -> Int64, protocolClasses: [AnyClass]? = nil) async throws -> UpdateAvailability {
        let bytes = try await fetchManifest(spec: spec, policy: policy, protocolClasses: protocolClasses)
        return try policy.verify(envelope: bytes, now: clock())
    }

    static func fetchCheckedArchive(for release: VerifiedRelease, redirectHosts: Set<String>, clock: @Sendable () -> Int64, protocolClasses: [AnyClass]? = nil,
                                    progress: (@Sendable (Double) -> Void)? = nil) async throws -> CheckedArchiveFile {
        guard release.isFresh(at: clock()) else { throw UpdateError.invalidValidity }
        guard let count = Int(exactly: release.manifest.assetSize), (1...ArchiveLimits.ceiling).contains(count) else { throw TransportError.sizeLimit }
        let spec = try DownloadSpec(endpoint: release.manifest.assetURL, maximumBytes: count, expectedBytes: count, redirectHosts: redirectHosts)
        let file: PrivateFile.Writer
        do { file = try PrivateFile.Writer(maximum: count) } catch { throw TransportError.storage }
        progress?(0)
        try await fetch(spec: spec, protocolClasses: protocolClasses) { piece in
            do { try piece.withUnsafeBytes { try file.append($0) } } catch { throw TransportError.storage }
            progress?(Double(file.count) / Double(count))
        }
        return try ArchiveIntegrity.verify(file.finish(), for: release, now: clock())
    }

    static func fetch(spec: DownloadSpec, protocolClasses: [AnyClass]? = nil) async throws -> Data {
        var data = Data()
        try await fetch(spec: spec, protocolClasses: protocolClasses) { data.append(contentsOf: $0) }
        return data
    }

    /// Bounded async byte stream. URLSession performs default TLS trust; no custom certificate overrides.
    private static func fetch(spec: DownloadSpec, protocolClasses: [AnyClass]?, _ sink: ([UInt8]) throws -> Void) async throws {
        let queue = OperationQueue(); queue.maxConcurrentOperationCount = 1
        let guardDelegate = RedirectGuard(spec: spec)
        let session = URLSession(configuration: configuration(protocolClasses: protocolClasses,maximumBytes:spec.maximumBytes), delegate: guardDelegate, delegateQueue: queue)
        defer { session.invalidateAndCancel() }
        do {
            try Task.checkCancellation()
            let (stream, response) = try await session.bytes(for: DownloadSpec.request(spec.endpoint))
            defer { stream.task.cancel() }
            guard let http = response as? HTTPURLResponse, http.statusCode == 200, let responseURL = http.url,
                  guardDelegate.acceptsResponseURL(responseURL) else { throw TransportError.invalidResponse }
            if let encoding = http.value(forHTTPHeaderField: "Content-Encoding"), encoding.lowercased() != "identity" { throw TransportError.invalidResponse }
            var declared: Int?
            if let length = http.value(forHTTPHeaderField: "Content-Length") {
                guard !length.isEmpty, length.utf8.allSatisfy({ (48...57).contains($0) }), let count = Int(length), count >= 0 else { throw TransportError.invalidResponse }
                guard count <= spec.maximumBytes else { throw TransportError.sizeLimit }
                if let exact = spec.expectedBytes, count != exact { throw TransportError.lengthMismatch }
                declared = count
            }
            let limit = min(spec.maximumBytes, spec.expectedBytes ?? spec.maximumBytes, declared ?? spec.maximumBytes)
            // No more than the smallest of the three limits is ever kept.
            var piece = [UInt8](), count = 0
            piece.reserveCapacity(min(limit, 256 * 1024))
            for try await byte in stream {
                guard count < limit else { throw spec.maximumBytes == limit && spec.expectedBytes == nil && declared == nil ? TransportError.sizeLimit : TransportError.lengthMismatch }
                piece.append(byte); count += 1
                if piece.count == 256 * 1024 {
                    try Task.checkCancellation()
                    try sink(piece)
                    piece.removeAll(keepingCapacity: true)
                }
            }
            try Task.checkCancellation()
            guard count > 0, declared.map({ count == $0 }) ?? true, spec.expectedBytes.map({ count == $0 }) ?? true else { throw TransportError.lengthMismatch }
            if !piece.isEmpty { try sink(piece) }
        } catch let error as TransportError { throw error }
        catch is CancellationError { throw TransportError.cancelled }
        catch { if Task.isCancelled { throw TransportError.cancelled }; throw TransportError.network } // do not expose signed CDN URLs, cookies or raw error details
    }
}
