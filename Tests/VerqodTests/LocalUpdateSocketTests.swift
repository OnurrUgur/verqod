import XCTest
import Foundation
import Darwin
@testable import Verqod

final class LocalUpdateSocketTests:XCTestCase {
    func testPrivateListenerExchangesOnDedicatedBoundedConnection() throws {
        let listener=try LocalUpdateSocket.Listener()
        let client=try LocalUpdateSocket.connect(to:listener.path,timeoutMilliseconds:500)
        defer{close(client)}
        let accepted=try listener.accept(timeoutMilliseconds:500)
        defer{close(accepted)}
        var value:UInt8=0x53
        XCTAssertEqual(Darwin.write(client,&value,1),1)
        var observed:UInt8=0
        XCTAssertEqual(Darwin.read(accepted,&observed,1),1)
        XCTAssertEqual(observed,value)
        XCTAssertThrowsError(try listener.accept(timeoutMilliseconds:100))
    }
    func testCandidateWaitsBeyondTwoSecondsForVerifiedHelperChallenge() throws {
        let listener=try LocalUpdateSocket.Listener()
        let client=try LocalUpdateSocket.connect(to:listener.path,timeoutMilliseconds:500)
        defer{close(client)}
        let accepted=try listener.accept(timeoutMilliseconds:500)
        defer{close(accepted)}
        let echoed=expectation(description:"candidate remains connected during slow helper verification")
        DispatchQueue.global().async {
            defer {echoed.fulfill()}
            do {try CandidateReadinessChallenge.respondAfterApplicationReady(fd:client)}
            catch {XCTFail("candidate disconnected before helper challenge: \(error)")}
        }
        Thread.sleep(forTimeInterval:2.2)
        var challenge=Data(repeating:0x53,count:80)
        XCTAssertEqual(challenge.withUnsafeMutableBytes {Darwin.write(accepted,$0.baseAddress,80)},80)
        var result=Data(count:80)
        var descriptor=pollfd(fd:accepted,events:Int16(POLLIN),revents:0)
        if poll(&descriptor,1,1000)==1 {
            XCTAssertEqual(result.withUnsafeMutableBytes{Darwin.read(accepted,$0.baseAddress,80)},80)
            XCTAssertEqual(result,challenge)
        } else {XCTFail("candidate did not echo delayed challenge")}
        wait(for:[echoed],timeout:2)
    }

    func testClientRefusesForeignOrNonprivateSocketLocation() throws {
        let listener=try LocalUpdateSocket.Listener()
        let root=URL(fileURLWithPath:listener.path).deletingLastPathComponent()
        try FileManager.default.setAttributes([.posixPermissions:0o755],ofItemAtPath:root.path)
        defer{try? FileManager.default.setAttributes([.posixPermissions:0o700],ofItemAtPath:root.path)}
        XCTAssertThrowsError(try LocalUpdateSocket.connect(to:listener.path,timeoutMilliseconds:100))
        XCTAssertThrowsError(try LocalUpdateSocket.connect(to:"/tmp/not-a-verqod-socket",timeoutMilliseconds:100))
    }
}
