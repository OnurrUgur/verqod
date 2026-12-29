import XCTest
@testable import Verqod

final class UpdateAdmissionGateTests: XCTestCase {
    func testDrainRefusesNewRequestsAndDoesNotInterruptActiveOnes() throws {
        let gate = UpdateAdmissionGate()
        let first = try XCTUnwrap(gate.admit())
        let second = try XCTUnwrap(gate.admit())
        let drain = try XCTUnwrap(gate.beginDrain())
        XCTAssertNil(gate.admit())
        XCTAssertFalse(gate.seal(drain))
        gate.finish(first)
        XCTAssertFalse(gate.seal(drain))
        gate.finish(first) // Duplicate release must not hide the second request.
        XCTAssertFalse(gate.seal(drain))
        gate.finish(second)
        XCTAssertTrue(gate.seal(drain))
        XCTAssertNil(gate.admit())
        XCTAssertTrue(gate.cancel(drain))
        XCTAssertNotNil(gate.admit())
    }

    func testCancelReopensWithoutDroppingExistingRequestsOrAcceptingStaleDrainToken() throws {
        let gate = UpdateAdmissionGate()
        let first = try XCTUnwrap(gate.admit())
        let a = try XCTUnwrap(gate.beginDrain())
        XCTAssertNil(gate.beginDrain())
        XCTAssertTrue(gate.cancel(a))
        let second = try XCTUnwrap(gate.admit())
        let b = try XCTUnwrap(gate.beginDrain())
        XCTAssertFalse(gate.cancel(a))
        XCTAssertFalse(gate.seal(a))
        gate.finish(second)
        XCTAssertFalse(gate.seal(b))
        gate.finish(first)
        XCTAssertTrue(gate.seal(b))
        XCTAssertFalse(gate.commit(a))
        XCTAssertFalse(gate.commit(b))
        XCTAssertTrue(gate.authorizeHandoff(b))
        XCTAssertTrue(gate.commit(b))
        XCTAssertFalse(gate.cancel(b))
        XCTAssertNil(gate.admit())
    }

    func testAuthenticatedHandoffCannotBeReopenedByLateCancellation() throws {
        let gate = UpdateAdmissionGate()
        let ticket = try XCTUnwrap(gate.beginDrain())
        XCTAssertTrue(gate.seal(ticket))
        XCTAssertTrue(gate.authorizeHandoff(ticket))
        XCTAssertFalse(gate.cancel(ticket))
        XCTAssertNil(gate.admit())
        XCTAssertFalse(gate.authorizeHandoff(ticket))
        XCTAssertTrue(gate.commit(ticket))
        XCTAssertNil(gate.admit())
    }

    func testAdmissionRaceWithDrainHasConsistentLinearization() throws {
        for _ in 0..<40 {
            let gate = UpdateAdmissionGate()
            let sync = NSLock()
            let existing = try XCTUnwrap(gate.admit())
            var admitted: [UpdateAdmissionGate.Request] = [existing]
            var ticket: UpdateAdmissionGate.Drain?
            DispatchQueue.concurrentPerform(iterations: 32) { i in
                if i == 16 {
                    let selected = gate.beginDrain()
                    sync.lock(); ticket = selected; sync.unlock()
                } else if let permit = gate.admit() {
                    sync.lock(); admitted.append(permit); sync.unlock()
                }
            }
            let drain = try XCTUnwrap(ticket)
            DispatchQueue.concurrentPerform(iterations: 32) { _ in
                XCTAssertNil(gate.admit())
            }
            XCTAssertFalse(admitted.isEmpty)
            XCTAssertFalse(gate.seal(drain))
            DispatchQueue.concurrentPerform(iterations: admitted.count) { i in
                gate.finish(admitted[i])
            }
            XCTAssertTrue(gate.seal(drain))
        }
    }

    func testExistingRequestCanRetainPhoneCleanupWhileDrainRejectsNewRequests() throws {
        let gate=UpdateAdmissionGate()
        let parent=try XCTUnwrap(gate.admit())
        let drain=try XCTUnwrap(gate.beginDrain())
        XCTAssertNil(gate.admit())
        let cleanup=try XCTUnwrap(gate.retainContinuation(of:parent))
        gate.finish(parent)
        XCTAssertNil(gate.retainContinuation(of:parent))
        XCTAssertFalse(gate.seal(drain))
        gate.finish(cleanup)
        XCTAssertTrue(gate.seal(drain))
        XCTAssertNil(gate.retainContinuation(of:cleanup))
    }

    func testBoundedDrainTimeoutReopensAdmissionWithoutInterruptingExistingWork() async throws {
        let gate=UpdateAdmissionGate()
        let first=try XCTUnwrap(gate.admit())
        let result=await gate.drain(timeoutMilliseconds:80)
        XCTAssertNil(result)
        let second=try XCTUnwrap(gate.admit())
        let ticket=try XCTUnwrap(gate.beginDrain())
        gate.finish(second)
        XCTAssertFalse(gate.seal(ticket))
        gate.finish(first)
        XCTAssertTrue(gate.seal(ticket))
    }
    func testBoundedDrainReturnsSealedTicketAfterExistingWorkFinishes() async throws {
        let gate=UpdateAdmissionGate()
        let first=try XCTUnwrap(gate.admit())
        let release=Task {
            try await Task.sleep(nanoseconds:100_000_000)
            gate.finish(first)
        }
        let ticket=await gate.drain(timeoutMilliseconds:1000)
        _=try await release.value
        let sealed=try XCTUnwrap(ticket)
        XCTAssertNil(gate.admit())
        XCTAssertTrue(gate.cancel(sealed))
        XCTAssertNotNil(gate.admit())
    }
}
