import Foundation
import Darwin

/// Point-in-time native distribution and Gatekeeper verification. The caller
/// must still bind this observation to a verified manifest and a stable stage
/// and repeat immediately before any filesystem exchange and before relaunch.
public struct NotarizedApplicationEvidence: Sendable, Equatable {
    public let bundle: VerifiedApplicationBundle
    fileprivate init(_ bundle: VerifiedApplicationBundle) { self.bundle=bundle }
}

public enum NotarizedApplicationVerifier {
    typealias Runner = (String,[String]) throws -> (Int32,String)

    public static func verify(at app:URL, policy:ApplicationBundlePolicy) throws -> NotarizedApplicationEvidence {
        let before=try ApplicationBundleVerifier.verify(at:app,policy:policy)
        try assess(app,run:runSystem)
        let after=try ApplicationBundleVerifier.verify(at:app,policy:policy)
        guard before==after else { throw UpdateError.invalidSignature }
        return NotarizedApplicationEvidence(after)
    }

    /// Nonpublic injected runner exists only to test assessment semantics. The
    /// public entry always launches the fixed macOS tools, not a caller command.
    static func assess(_ app:URL,run:Runner) throws {
        let path=app.standardizedFileURL.path
        let distribution=try run("/usr/bin/syspolicy_check",["distribution",path])
        guard distribution.0==0 else { throw UpdateError.invalidSignature }
        let gatekeeper=try run("/usr/sbin/spctl",["--assess","--type","execute","-vv",path])
        let source=gatekeeper.1.split(whereSeparator:\.isNewline).map{String($0)}.filter{$0.hasPrefix("source=")}
        guard gatekeeper.0==0,source==["source=Notarized Developer ID"] else { throw UpdateError.invalidSignature }
    }

    private final class Capture: @unchecked Sendable {
        private let lock=NSLock()
        private var bytes=Data(), overflow=false, error=false
        func append(_ data:Data) {
            lock.withLock {
                if bytes.count+data.count>64*1024 { overflow=true }
                else if !overflow { bytes.append(data) }
            }
        }
        func failed() {lock.withLock{error=true}}
        func output() throws -> String {
            try lock.withLock {
                guard !overflow,!error,let text=String(data:bytes,encoding:.utf8) else {throw UpdateError.invalidSignature}
                return text
            }
        }
    }
    private static func runSystem(_ executable:String,_ arguments:[String]) throws -> (Int32,String) {
        // Launch explicit Apple-provided executables without a shell or inherited
        // environment/secret values. Never request elevation or bypass Gatekeeper.
        guard ["/usr/bin/syspolicy_check","/usr/sbin/spctl"].contains(executable) else {throw UpdateError.invalidConfiguration}
        let p=Process(), pipe=Pipe(), completed=DispatchSemaphore(value:0), drained=DispatchSemaphore(value:0)
        let capture=Capture()
        p.executableURL=URL(fileURLWithPath:executable);p.arguments=arguments
        p.environment=["PATH":"/usr/bin:/usr/sbin:/bin:/sbin","LC_ALL":"C","LANG":"C"]
        p.standardInput=FileHandle.nullDevice;p.standardOutput=pipe;p.standardError=pipe
        p.terminationHandler={_ in completed.signal()}
        do {try p.run()} catch {throw UpdateError.invalidSignature}
        try? pipe.fileHandleForWriting.close()
        DispatchQueue.global(qos:.utility).async {
            defer {drained.signal()}
            do {
                while let data=try pipe.fileHandleForReading.read(upToCount:4096),!data.isEmpty {capture.append(data)}
            } catch {capture.failed()}
        }
        guard completed.wait(timeout:.now()+120) == .success else {
            if p.isRunning {p.terminate()}
            if completed.wait(timeout:.now()+2) != .success,p.isRunning { kill(p.processIdentifier,SIGKILL) }
            try? pipe.fileHandleForReading.close()
            throw UpdateError.invalidSignature
        }
        guard drained.wait(timeout:.now()+2) == .success else {
            try? pipe.fileHandleForReading.close()
            throw UpdateError.invalidSignature
        }
        try? pipe.fileHandleForReading.close()
        return (p.terminationStatus,try capture.output())
    }
}
