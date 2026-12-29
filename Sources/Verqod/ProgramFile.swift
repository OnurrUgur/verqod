import Foundation
import Security
import Darwin

/// The processor types a Mac program can be built for.
enum Processor: String, CaseIterable, Sendable {
    case arm64, x86_64

    fileprivate init?(cpuType: UInt32) {
        switch cpuType {
        case 0x0100_000C: self = .arm64
        case 0x0100_0007: self = .x86_64
        default: return nil
        }
    }
    /// What this code was compiled for, also when Rosetta translates it.
    static var running: Processor? {
        #if arch(arm64)
        return .arm64
        #elseif arch(x86_64)
        return .x86_64
        #else
        return nil
        #endif
    }
    static var isTranslated: Bool {
        var value: Int32 = 0, size = MemoryLayout<Int32>.size
        return sysctlbyname("sysctl.proc_translated", &value, &size, nil, 0) == 0 && value == 1
    }
}

/// Reads which processors a program file serves. It looks at headers only, and
/// says nothing about who made the file; the signature checks do that.
enum ProgramFile {
    enum Kind: UInt32 { case program = 2, library = 6, plugin = 8 }

    /// Refuses anything but a single regular file with one 64-bit slice for each processor.
    static func processors(of url: URL, kinds: Set<Kind> = [.program]) throws -> Set<Processor> {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw UpdateError.invalidManifest }
        defer { close(fd) }
        var node = stat()
        guard fstat(fd, &node) == 0, node.st_mode & S_IFMT == S_IFREG, node.st_nlink == 1, node.st_size >= 32 else { throw UpdateError.invalidManifest }
        let length = UInt64(node.st_size)

        func bytes(_ offset: UInt64, _ count: Int) throws -> [UInt8] {
            var buffer = [UInt8](repeating: 0, count: count)
            guard let start = off_t(exactly: offset), buffer.withUnsafeMutableBytes({ pread(fd, $0.baseAddress, count, start) }) == count
                else { throw UpdateError.unsupportedBuild }
            return buffer
        }
        func big(_ data: [UInt8], _ at: Int) -> UInt32 { data[at..<at + 4].reduce(0) { $0 << 8 | UInt32($1) } }
        func little(_ data: [UInt8], _ at: Int) -> UInt32 { data[at..<at + 4].reversed().reduce(0) { $0 << 8 | UInt32($1) } }
        func slice(at offset: UInt64) throws -> Processor {
            let header = try bytes(offset, 32)
            guard little(header, 0) == 0xFEED_FACF, let processor = Processor(cpuType: little(header, 4)),
                  let kind = Kind(rawValue: little(header, 12)), kinds.contains(kind) else { throw UpdateError.unsupportedBuild }
            return processor
        }

        let start = try bytes(0, 8)
        guard big(start, 0) == 0xCAFE_BABE else { return [try slice(at: 0)] }
        let count = Int(big(start, 4))
        guard (1...Processor.allCases.count).contains(count) else { throw UpdateError.unsupportedBuild }
        let table = try bytes(8, count * 20)
        var found = Set<Processor>(), end = UInt64(8 + count * 20)
        let entries = (0..<count).map { (cpu: big(table, $0 * 20), offset: UInt64(big(table, $0 * 20 + 8)), size: UInt64(big(table, $0 * 20 + 12))) }
        for entry in entries.sorted(by: { $0.offset < $1.offset }) {
            // Both headers must name the same processor, and slices must not overlap.
            guard entry.offset >= end, entry.size >= 32, entry.offset + entry.size <= length,
                  let processor = Processor(cpuType: entry.cpu), try slice(at: entry.offset) == processor,
                  found.insert(processor).inserted else { throw UpdateError.unsupportedBuild }
            end = entry.offset + entry.size
        }
        return found
    }

    /// The program must run here as it is. A universal app that Rosetta runs is
    /// refused: macOS could start either half, and only one would be expected.
    static func runnableProcessors(of url: URL) throws -> Set<Processor> {
        let found = try processors(of: url)
        guard let running = Processor.running, found.contains(running), found.count == 1 || !Processor.isTranslated
            else { throw UpdateError.unsupportedBuild }
        return found
    }
}

/// The signature of each half of a universal program. macOS gives every half
/// its own code hash, and by default shows only the one for this Mac.
enum SignedSlices {
    static func information(of bundle: URL, processors: Set<Processor>) throws -> [Processor: [String: Any]] {
        var result: [Processor: [String: Any]] = [:]
        for processor in processors {
            var code: SecStaticCode?, info: CFDictionary?
            let attributes = [kSecCodeAttributeArchitecture as String: processor.rawValue]
            guard SecStaticCodeCreateWithPathAndAttributes(bundle as CFURL, [], attributes as CFDictionary, &code) == errSecSuccess, let code,
                  SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
                  let values = info as? [String: Any] else { throw UpdateError.invalidSignature }
            result[processor] = values
        }
        return result
    }

    static func codeID(_ information: [String: Any]) -> String? {
        guard let hash = information[kSecCodeInfoUnique as String] as? Data, hash.count == 20 else { return nil }
        return hash.map { String(format: "%02x", $0) }.joined()
    }

    static func codeIDs(of bundle: URL, processors: Set<Processor>) throws -> [Processor: String] {
        try information(of: bundle, processors: processors).mapValues {
            guard let id = codeID($0) else { throw UpdateError.invalidSignature }
            return id
        }
    }

    /// Requirement text for "one of exactly these halves". Checking all
    /// halves against a single hash can never succeed.
    static func requirement(_ base: String, codeIDs: [Processor: String]) -> String {
        "(\(base)) and (" + codeIDs.values.sorted().map { "cdhash H\"\($0)\"" }.joined(separator: " or ") + ")"
    }
}

/// `NativeUpdaterHelperCodeID` in the app's Info.plist: one hash as text for a
/// helper with one processor type, or a dictionary with a hash for each type.
enum HelperPin {
    static let field = "NativeUpdaterHelperCodeID"

    static func value(for codeIDs: [Processor: String]) -> Any {
        if codeIDs.count == 1, let only = codeIDs.values.first { return only }
        return named(codeIDs)
    }
    /// Only the one form that `value(for:)` writes is accepted.
    static func matches(_ pin: Any?, codeIDs: [Processor: String]) -> Bool {
        guard !codeIDs.isEmpty, codeIDs.values.allSatisfy(isCodeID) else { return false }
        if codeIDs.count == 1 { return (pin as? String) == codeIDs.values.first }
        return (pin as? [String: String]) == named(codeIDs)
    }
    /// For a running helper that knows only its own hash.
    static func names(_ codeID: String, in pin: Any?) -> Bool {
        guard isCodeID(codeID) else { return false }
        if let text = pin as? String { return text == codeID }
        guard let running = Processor.running, let pins = pin as? [String: String] else { return false }
        return pins[running.rawValue] == codeID
    }
    private static func named(_ codeIDs: [Processor: String]) -> [String: String] {
        var result: [String: String] = [:]
        for (processor, id) in codeIDs { result[processor.rawValue] = id }
        return result
    }
    private static func isCodeID(_ text: String) -> Bool {
        text.utf8.count == 40 && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}
