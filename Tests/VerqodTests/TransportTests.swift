import XCTest
import Foundation
@testable import Verqod

final class TransportTests: XCTestCase {
    private func spec(path: String = "ok", limit: Int = 16, exact: Int? = nil, redirects: Set<String> = []) throws -> DownloadSpec {
        try DownloadSpec(endpoint: "https://fixture.example/\(path)", maximumBytes: limit, expectedBytes: exact, redirectHosts: redirects)
    }
    func testSuccessfulBoundedDownload() async throws {
        let result = try await NativeTransport.fetch(spec: spec(), protocolClasses: [FixtureProtocol.self])
        XCTAssertEqual(result, Data("hello".utf8))
    }
    func testRejectsStatusAndUnexpectedCompression() async throws {
        for path in ["status", "compressed"] {
            do { _ = try await NativeTransport.fetch(spec: spec(path: path), protocolClasses: [FixtureProtocol.self]); XCTFail("Expected rejection \(path)") }
            catch { XCTAssertTrue(error is TransportError, "\(error)") }
        }
    }
    func testRejectsDeclaredAndStreamingSizeOverflow() async throws {
        for path in ["declaredOversize", "streamOversize"] {
            do { _ = try await NativeTransport.fetch(spec: spec(path: path, limit: 4), protocolClasses: [FixtureProtocol.self]); XCTFail("Expected size error") }
            catch { XCTAssertEqual(error as? TransportError, .sizeLimit) }
        }
    }
    func testTruncationAndExactSizeMismatchFail() async throws {
        for path in ["truncated", "ok"] {
            do { _ = try await NativeTransport.fetch(spec: spec(path: path, exact: 8), protocolClasses: [FixtureProtocol.self]); XCTFail("Expected mismatch") }
            catch { XCTAssertTrue(error is TransportError) }
        }
    }
    func testRejectsNonHTTPSAndMalformedEndpoints() throws {
        for url in ["http://fixture.example/ok", "https://fixture.example@other.example/ok", "https://fixture.example:444/ok", "https://fixture.example/ok#x", "https://fixture.example/ok?secret=1", "https://fixture.example%2fother.example/ok"] {
            XCTAssertThrowsError(try DownloadSpec(endpoint: url, maximumBytes: 16, expectedBytes: nil, redirectHosts: []), url)
        }
    }
    func testRedirectPolicyRejectsCrossHostSchemeCredentialsAndTooMany() throws {
        let s = try spec(redirects: ["assets.example"])
        XCTAssertTrue(s.permitsRedirect(URL(string: "https://assets.example/a?short-lived=opaque")!, count: 1))
        for url in ["http://assets.example/a", "https://evil.example/a", "https://assets.example@evil.example/a", "https://assets.example:444/a", "https://assets.example/a#frag", "https://assets.example/../a", "https://assets.example/a//b", "https://assets.example/%2e%2e/a", "https://assets.example/%2foutside", "https://assets.example/%00", "https://assets.example/a?bad=%00"] {
            XCTAssertFalse(s.permitsRedirect(URL(string: url)!, count: 1), url)
        }
        XCTAssertFalse(s.permitsRedirect(URL(string: "https://assets.example/a")!, count: 4))
        XCTAssertFalse(try spec().permitsRedirect(URL(string: "https://fixture.example/a")!, count: 1))
    }

    func testGitHubSignedMetadataOnlyRedirectsThroughSameRepositoryAssetOrExactReleaseCDN() throws {
        let spec = try DownloadSpec(endpoint:"https://github.com/example/product/releases/latest/download/authorization.json",
            maximumBytes:96*1024,expectedBytes:nil,redirectHosts:["release-assets.githubusercontent.com"])
        let exact = URL(string:"https://github.com/example/product/releases/download/v0.1.0/authorization.json")!
        let cdn = URL(string:"https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/123/5fccaceb-b30f-4939-bb7a-f54e5c908a95?sig=opaque%2Bvalue")!
        XCTAssertTrue(spec.permitsRedirect(exact,count:1))
        XCTAssertTrue(spec.permitsRedirect(cdn,count:2))
        // Current actual public GitHub release CDN route (HEAD observed),
        // as well as the older hex-suffixed route above.
        let currentCDN=URL(string:"https://release-assets.githubusercontent.com/github-production-release-asset/1468484769/5fccaceb-b30f-4939-bb7a-f54e5c908a95?sig=fixture")!
        XCTAssertTrue(spec.permitsRedirect(currentCDN,count:2))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://release-assets.githubusercontent.com/github-production-release-asset-evil/123/5fccaceb-b30f-4939-bb7a-f54e5c908a95")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://release-assets.githubusercontent.com/github-production-release-asset/abc/5fccaceb-b30f-4939-bb7a-f54e5c908a95")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://github.com/other/product/releases/download/v0.1.0/authorization.json")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://github.com/example/product/releases/download/v0.1.0/manifest.json")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://release-assets.githubusercontent.com.evil.example/asset")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://release-assets.githubusercontent.com/asset")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(exact,count:3))
        XCTAssertFalse(spec.permitsRedirect(currentCDN,count:2,from:cdn),"CDN cannot redirect onward")
        XCTAssertFalse(spec.permitsRedirect(URL(string:"http://release-assets.githubusercontent.com/github-production-release-asset/1468484769/5fccaceb-b30f-4939-bb7a-f54e5c908a95")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://user@release-assets.githubusercontent.com/github-production-release-asset/1468484769/5fccaceb-b30f-4939-bb7a-f54e5c908a95")!,count:1))
        XCTAssertFalse(spec.permitsRedirect(URL(string:"https://release-assets.githubusercontent.com/github-production-release-asset/1468484769/5fccaceb-b30f-4939-bb7a-f54e5c908a95/extra")!,count:1))
    }

    func testAllowedCDNResponseWithoutObservedRedirectIsRejected() async throws {
        do { _ = try await NativeTransport.fetch(spec: spec(path: "spoofedResponse", redirects: ["assets.example"]), protocolClasses: [FixtureProtocol.self]); XCTFail("Unexpected unobserved redirect") }
        catch { XCTAssertEqual(error as? TransportError, .invalidResponse) }
    }
    func testDeclaredLengthOverrunIsNotPolicyLimit() async throws {
        do { _ = try await NativeTransport.fetch(spec: spec(path: "declaredOverrun", limit: 16), protocolClasses: [FixtureProtocol.self]); XCTFail("Expected rejection") }
        catch { XCTAssertEqual(error as? TransportError, .lengthMismatch) }
    }
    func testEphemeralConfigurationDoesNotUseCookiesCredentialsOrCache() {
        let c = NativeTransport.configuration(protocolClasses: [FixtureProtocol.self])
        XCTAssertNil(c.httpCookieStorage); XCTAssertNil(c.urlCredentialStorage); XCTAssertNil(c.urlCache)
        XCTAssertFalse(c.httpShouldSetCookies)
    }

    func testResourceDeadlineScalesWithBoundedAssetSizeWithoutDisablingIdleTimeout() {
        let metadata=NativeTransport.configuration(maximumBytes:96*1024)
        let asset=NativeTransport.configuration(maximumBytes:64*1024*1024)
        XCTAssertEqual(metadata.timeoutIntervalForResource,60)
        XCTAssertGreaterThan(asset.timeoutIntervalForResource,60)
        XCTAssertLessThanOrEqual(asset.timeoutIntervalForResource,600)
        XCTAssertEqual(asset.timeoutIntervalForRequest,15)
    }
    func testCancelledTaskNeverReportsNetworkOrSuccess() async throws {
        let s = try spec()
        let task = Task { () throws -> Data in
            // Delay gives test deterministic cancellation before invoking transport.
            try? await Task.sleep(nanoseconds: 100_000_000)
            return try await NativeTransport.fetch(spec: s, protocolClasses: [FixtureProtocol.self])
        }
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") }
        catch { XCTAssertEqual(error as? TransportError, .cancelled) }
    }
    func testDisabledBuildCannotStartManifestFetch() async throws {
        do { _ = try await NativeTransport.fetchManifest(spec: spec(), policy: .disabled, protocolClasses: [FixtureProtocol.self]); XCTFail("Expected disabled") }
        catch { XCTAssertEqual(error as? UpdateError, .unsupportedBuild) }
    }
}

/// URLSession fixture intercepts every request. No socket access and no user data.
private final class FixtureProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, url.scheme == "https", url.host == "fixture.example", request.httpMethod == "GET", request.value(forHTTPHeaderField: "Authorization") == nil, request.value(forHTTPHeaderField: "Cookie") == nil else {
            client?.urlProtocol(self, didFailWithError: URLError(.unsupportedURL)); return
        }
        var headers: [String:String] = ["Content-Length":"5"]
        var status = 200
        var responseURL = url
        var chunks = [Data("hello".utf8)]
        switch url.lastPathComponent {
        case "status": status = 404
        case "compressed": headers["Content-Encoding"] = "gzip"
        case "declaredOversize": headers["Content-Length"] = "9999"
        case "streamOversize": headers = [:]; chunks = [Data("ab".utf8), Data("cd".utf8), Data("ef".utf8)]
        case "truncated": headers["Content-Length"] = "8"
        case "declaredOverrun": headers["Content-Length"] = "4"
        case "spoofedResponse": responseURL = URL(string: "https://assets.example/asset")!
        case "ok": break
        default: status = 500
        }
        let response = HTTPURLResponse(url: responseURL, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        for chunk in chunks { client?.urlProtocol(self, didLoad: chunk) }
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
