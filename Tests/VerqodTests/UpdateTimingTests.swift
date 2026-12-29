import XCTest
@testable import Verqod

/// A signed trial failed because one waiting function refused a limit that its
/// caller had raised. Every limit in use must be accepted by the function it is given to.
final class UpdateTimingTests: XCTestCase {
    func testEveryWaitInUseIsAccepted() throws {
        let largest = UInt64(ArchiveLimits.ceiling)
        for limit in [UpdateTiming.restartMilliseconds, UpdateTiming.preparationMilliseconds(largest), 20_000 + UpdateTiming.extraMilliseconds(largest)] {
            XCTAssertLessThanOrEqual(limit, UpdateTiming.longestMilliseconds)
            let listener = try LocalUpdateSocket.Listener(), start = Date()
            struct Enough: Error {}
            // It must still be waiting after a moment, not refuse the limit.
            XCTAssertThrowsError(try listener.accept(timeoutMilliseconds: limit, whileWaiting: { if Date().timeIntervalSince(start) > 0.2 { throw Enough() } })) {
                XCTAssertTrue($0 is Enough, "\(limit): \($0)")
            }
        }
    }
}
