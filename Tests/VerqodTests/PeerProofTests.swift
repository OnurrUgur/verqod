import XCTest
import Foundation
import Darwin
import CryptoKit
import Security
@testable import Verqod

final class PeerProofTests: XCTestCase {
    private let fixtureID = "test.example.updater.peer"
    private func run(_ path: String, _ args: [String]) throws {
        let p = Process(); p.executableURL = URL(fileURLWithPath: path); p.arguments = args
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw UpdateError.invalidConfiguration }
    }
    private func staticID(_ file: URL) throws -> String {
        var code: SecStaticCode?; var info: CFDictionary?
        guard SecStaticCodeCreateWithPath(file as CFURL, [], &code) == errSecSuccess, let code,
            SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
            let dictionary = info as? [String: Any],
            let hash = dictionary[kSecCodeInfoUnique as String] as? Data else { throw UpdateError.invalidSignature }
        return hash.map { String(format: "%02x", $0) }.joined()
    }
    private func withPeer(suppliedKey: Data, mode: String? = nil, expectedExit: Int32? = nil, side: (Int32, pid_t, String) throws -> Void) throws {
        let root = URL(fileURLWithPath: "/tmp/keynod-peer-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("peer")
        let source = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures/Phase4Peer/peer.c")
        try run("/usr/bin/clang", [source.path, "-o", file.path])
        try run("/usr/bin/codesign", ["--force", "--sign", "-", "--identifier", fixtureID, file.path])
        let cdhash = try staticID(file)
        let path = root.appendingPathComponent("s").path
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX); addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let utf = Array(path.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { b in b.copyBytes(from: utf.map { UInt8(bitPattern:$0) }) }
        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { throw UpdateError.invalidConfiguration }
        defer { close(listener) }
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self,capacity: 1) { Darwin.bind(listener,$0,socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard rc == 0, listen(listener, 1) == 0 else { throw UpdateError.invalidConfiguration }
        let p = Process(), pipe = Pipe()
        p.executableURL = file; p.arguments = [path] + (mode.map { [$0] } ?? []); p.standardInput = pipe
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run()
        defer { if p.isRunning { p.terminate() }; p.waitUntilExit() }
        try pipe.fileHandleForWriting.write(contentsOf: suppliedKey); try pipe.fileHandleForWriting.close()
        var pe = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        guard poll(&pe,1,2000) == 1 else { throw UpdateError.invalidTransition }
        let fd = accept(listener,nil,nil)
        guard fd >= 0 else { throw UpdateError.invalidTransition }
        defer { close(fd) }
        try side(fd,p.processIdentifier,cdhash)
        if let expectedExit {
            let deadline = DispatchTime.now().uptimeNanoseconds + 3_000_000_000
            while p.isRunning && DispatchTime.now().uptimeNanoseconds < deadline {
                Thread.sleep(forTimeInterval: 0.02)
            }
            XCTAssertFalse(p.isRunning, "peer must finish bounded handshake")
            if !p.isRunning { XCTAssertEqual(p.terminationStatus, expectedExit) }
        }
    }
    func testSeparateProcessCodeIdentityAndOneUseChallenge() throws {
        let secret = Data(repeating: 0x52,count:32) // synthetic test key
        try withPeer(suppliedKey: secret, expectedExit: 0) { fd, pid, hash in
            let peer = try SocketPeerProof.verify(fd: fd, expectedPID: pid, requirement: "identifier \"\(fixtureID)\"", codeID: hash)
            XCTAssertEqual(peer.pid,pid)
            let challenge = try PeerChallenge(transaction: UUID(), releaseDigest: Data(repeating: 0xA4,count:32))
            try challenge.authenticate(fd: fd, secret: secret, peer: peer)
            XCTAssertThrowsError(try challenge.authenticate(fd: fd, secret: secret, peer: peer))
        }
    }
    func testBoundedLongerInitialWireAllowsSlowGenuinePeerButNotTrickle() throws {
        let secret=Data(repeating:0x52,count:32)
        try withPeer(suppliedKey:secret,mode:"slow-genuine",expectedExit:0){fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            try PeerChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
                .authenticate(fd:fd,secret:secret,peer:peer,wireTimeoutMilliseconds:5000,beforeConfirmation:{})
        }
    }
    func testTrickledPeerCannotExtendAbsoluteDeadline() throws {
        let secret = Data(repeating: 0x52,count:32)
        try withPeer(suppliedKey: secret, mode: "slow") { fd, pid, hash in
            let peer = try SocketPeerProof.verify(fd: fd, expectedPID: pid, requirement: "identifier \"\(fixtureID)\"", codeID: hash)
            let challenge = try PeerChallenge(transaction: UUID(), releaseDigest: Data(repeating: 7,count:32))
            let start = DispatchTime.now().uptimeNanoseconds
            XCTAssertThrowsError(try challenge.authenticate(fd: fd, secret: secret, peer: peer))
            XCTAssertLessThan(Double(DispatchTime.now().uptimeNanoseconds-start)/1e9, 3.5)
        }
    }
    func testDifferentPeerRequirementOrHashRejected() throws {
        let secret = Data(repeating: 0x52,count:32)
        try withPeer(suppliedKey: secret) { fd, pid, hash in
            XCTAssertThrowsError(try SocketPeerProof.verify(fd: fd, expectedPID: pid, requirement: "identifier \"wrong.example\"", codeID: hash))
            XCTAssertThrowsError(try SocketPeerProof.verify(fd: fd, expectedPID: pid, requirement: "identifier \"\(fixtureID)\"", codeID: String(repeating:"0",count:40)))
        }
    }
    func testPinnedHostRejectsAdHocOrUnpinnedPeer() throws {
        try withPeer(suppliedKey:Data(repeating:1,count:32)) { fd,pid,hash in
            XCTAssertThrowsError(try SocketPeerProof.verifyPinnedHost(fd:fd,expectedPID:pid,
                teamID:"ABCDEFGHIJ",hostIdentifier:fixtureID,helperCodeID:hash))
        }
    }
    func testWrongInheritedCapabilityRejected() throws {
        try withPeer(suppliedKey: Data(repeating: 1,count:32)) { fd, pid, hash in
            let peer = try SocketPeerProof.verify(fd: fd, expectedPID: pid, requirement: "identifier \"\(fixtureID)\"", codeID: hash)
            let challenge = try PeerChallenge(transaction: UUID(), releaseDigest: Data(repeating: 3,count:32))
            XCTAssertThrowsError(try challenge.authenticate(fd: fd, secret: Data(repeating: 2,count:32), peer: peer))
        }
    }

    func testResponderAuthenticatesBothWaysAndBindsExactRelease() throws {
        let secret=Data(repeating:0x52,count:32)
        let tx=UUID(uuidString:"11111111-1111-1111-1111-111111111111")!
        try withPeer(suppliedKey:secret,mode:"initiator",expectedExit:0) { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let response=try PeerResponse(transaction:tx,releaseDigest:Data(repeating:0xA4,count:32))
            try response.authenticateFixture(fd:fd,secret:secret,peer:peer)
            XCTAssertThrowsError(try response.authenticateFixture(fd:fd,secret:secret,peer:peer))
        }
    }
    func testProtectedMutationHookRunsOnlyAfterExactConfirmedHostAndBeforeReady() throws {
        let secret=Data(repeating:0x52,count:32)
        let tx=UUID(uuidString:"11111111-1111-1111-1111-111111111111")!
        for mode in ["initiator-forged","initiator-replay","initiator"] {
            try withPeer(suppliedKey:secret,mode:mode,expectedExit:mode=="initiator" ? 0:nil) { fd,pid,hash in
                let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
                let response=try PeerResponse(transaction:tx,releaseDigest:Data(repeating:0xA4,count:32))
                var mutationCount=0
                if mode=="initiator" {
                    try response.authenticateFixture(fd:fd,secret:secret,peer:peer,beforeReady:{mutationCount+=1})
                    XCTAssertEqual(mutationCount,1)
                }else{
                    XCTAssertThrowsError(try response.authenticateFixture(fd:fd,secret:secret,peer:peer,beforeReady:{mutationCount+=1}))
                    XCTAssertEqual(mutationCount,0)
                }
            }
        }
    }

    func testResponderRejectsDifferentReleaseBeforeReply() throws {
        let secret=Data(repeating:0x52,count:32)
        let tx=UUID(uuidString:"11111111-1111-1111-1111-111111111111")!
        try withPeer(suppliedKey:secret,mode:"initiator") { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let response=try PeerResponse(transaction:tx,releaseDigest:Data(repeating:0xA5,count:32))
            XCTAssertThrowsError(try response.authenticateFixture(fd:fd,secret:secret,peer:peer))
        }
    }
    func testResponderRejectsForgedHostConfirmation() throws {
        let secret=Data(repeating:0x52,count:32)
        let tx=UUID(uuidString:"11111111-1111-1111-1111-111111111111")!
        try withPeer(suppliedKey:secret,mode:"initiator-forged") { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let response=try PeerResponse(transaction:tx,releaseDigest:Data(repeating:0xA4,count:32))
            XCTAssertThrowsError(try response.authenticateFixture(fd:fd,secret:secret,peer:peer))
        }
    }

    func testHostRejectsMissingOrForgedHelperReadyReceipt() throws {
        let secret=Data(repeating:0x52,count:32)
        for mode in ["omit-ready","forged-ready"] {
            try withPeer(suppliedKey:secret,mode:mode) { fd,pid,hash in
                let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
                let challenge=try PeerChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
                XCTAssertThrowsError(try challenge.authenticate(fd:fd,secret:secret,peer:peer))
            }
        }
    }
    func testResponderRejectsConfirmationForDifferentHelperNonce() throws {
        let secret=Data(repeating:0x52,count:32)
        let tx=UUID(uuidString:"11111111-1111-1111-1111-111111111111")!
        try withPeer(suppliedKey:secret,mode:"initiator-replay") { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let response=try PeerResponse(transaction:tx,releaseDigest:Data(repeating:0xA4,count:32))
            XCTAssertThrowsError(try response.authenticateFixture(fd:fd,secret:secret,peer:peer))
        }
    }

    func testKernelExitWatchRefusesLivePeerAndObservesActualExit() throws {
        let secret=Data(repeating:0x52,count:32)
        try withPeer(suppliedKey:secret,expectedExit:0) { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let watch=try KernelPeerExitWatch.observeFixture(fd:fd,peer:peer)
            XCTAssertFalse(try watch.waitForExit(timeoutMilliseconds:100))
            let challenge=try PeerChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
            try challenge.authenticate(fd:fd,secret:secret,peer:peer)
            XCTAssertTrue(try watch.waitForExit(timeoutMilliseconds:1500))
            XCTAssertTrue(try watch.waitForExit(timeoutMilliseconds:100))
        }
    }

    func testCandidateReadyMustEchoFreshExactTransactionOnVerifiedPeer() throws {
        let secret=Data(repeating:0x52,count:32)
        for mode in ["candidate","candidate-mismatch"] {
            try withPeer(suppliedKey:secret,mode:mode,expectedExit:mode=="candidate" ? 0:nil) { fd,pid,hash in
                let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
                let challenge=try CandidateReadinessChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
                if mode=="candidate" {
                    try challenge.authenticateFixture(fd:fd,peer:peer)
                    XCTAssertThrowsError(try challenge.authenticateFixture(fd:fd,peer:peer))
                } else {
                    XCTAssertThrowsError(try challenge.authenticateFixture(fd:fd,peer:peer))
                }
            }
        }
    }

    func testCandidateFailureIsAcknowledgedButNeverProducesReadyProof() throws {
        let secret=Data(repeating:0x52,count:32)
        try withPeer(suppliedKey:secret,mode:"candidate-refused",expectedExit:0) { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let challenge=try CandidateReadinessChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
            XCTAssertThrowsError(try challenge.authenticateFixture(fd:fd,peer:peer)){ error in
                XCTAssertEqual(error as? CandidateStartupRefusal,.authenticatedFailure)
            }
            XCTAssertThrowsError(try challenge.authenticateFixture(fd:fd,peer:peer))
        }
    }

    func testHostAuthorizationRunsOnlyAfterCorrectHelperResponseAndBeforeConfirmation() throws {
        let key=Data(repeating:0x52,count:32)
        var authorized=false
        try withPeer(suppliedKey:key,expectedExit:0) { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let challenge=try PeerChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
            try challenge.authenticate(fd:fd,secret:key,peer:peer,beforeConfirmation:{authorized=true})
        }
        XCTAssertTrue(authorized)
        authorized=false
        try withPeer(suppliedKey:Data(repeating:1,count:32)) { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let challenge=try PeerChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
            XCTAssertThrowsError(try challenge.authenticate(fd:fd,secret:key,peer:peer,beforeConfirmation:{authorized=true}))
        }
        XCTAssertFalse(authorized)
        try withPeer(suppliedKey:key) { fd,pid,hash in
            let peer=try SocketPeerProof.verify(fd:fd,expectedPID:pid,requirement:"identifier \"\(fixtureID)\"",codeID:hash)
            let challenge=try PeerChallenge(transaction:UUID(),releaseDigest:Data(repeating:0xA4,count:32))
            XCTAssertThrowsError(try challenge.authenticate(fd:fd,secret:key,peer:peer,beforeConfirmation:{throw UpdateError.invalidTransition}))
        }
    }
}
