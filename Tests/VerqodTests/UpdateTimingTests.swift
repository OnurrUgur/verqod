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

    func testWaitingEndsAtOnceWhenTheNewVersionEnds() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["60"]
        try process.run()
        let watch = ProcessExitWatch(pid: process.processIdentifier), listener = try LocalUpdateSocket.Listener(), start = Date()
        XCTAssertNoThrow(try watch.check())
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { process.terminate() }
        XCTAssertThrowsError(try listener.accept(timeoutMilliseconds: UpdateTiming.restartMilliseconds, whileWaiting: watch.check))
        XCTAssertLessThan(Date().timeIntervalSince(start), 10)
        XCTAssertThrowsError(try watch.check(), "it stays ended")
        process.waitUntilExit()
        XCTAssertThrowsError(try ProcessExitWatch(pid: process.processIdentifier).check(), "ended before the watch began")
    }
}
