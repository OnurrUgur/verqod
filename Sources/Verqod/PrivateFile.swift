import AppleArchive
import CryptoKit
import Darwin
import Foundation
import System

/// Bytes on disk without a name, hashed while they are written, so a large
/// archive never has to fit in memory.
///
/// The name exists for a moment, and a process of the same user could keep the
/// file open. The archive reader therefore hashes again what it really decodes.
final class PrivateFile: @unchecked Sendable {
    static let chunk = 1 << 20

    let size: Int
    let sha256: String
    private let descriptor: Int32

    private init(descriptor: Int32, size: Int, sha256: String) { self.descriptor = descriptor; self.size = size; self.sha256 = sha256 }
    deinit { close(descriptor) }

    final class Writer {
        private var descriptor: Int32
        private var hash = SHA256(), size = 0
        private let maximum: Int

        init(maximum: Int) throws {
            guard maximum > 0, maximum <= ArchiveLimits.ceiling else { throw UpdateError.invalidConfiguration }
            self.maximum = maximum
            let path = FileManager.default.temporaryDirectory.appendingPathComponent("verqod-" + UUID().uuidString).path
            descriptor = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard descriptor >= 0 else { throw UpdateError.invalidTransition }
            guard unlink(path) == 0 else { close(descriptor); descriptor = -1; throw UpdateError.invalidTransition }
        }
        deinit { if descriptor >= 0 { close(descriptor) } }

        var count: Int { size }
        func append(_ bytes: UnsafeRawBufferPointer) throws {
            guard descriptor >= 0, bytes.count <= maximum - size else { throw UpdateError.archiveMismatch }
            try PrivateFile.write(bytes, to: descriptor)
            hash.update(bufferPointer: bytes)
            size += bytes.count
        }
        func finish() throws -> PrivateFile {
            guard descriptor >= 0, size > 0 else { throw UpdateError.archiveMismatch }
            defer { descriptor = -1 }
            return PrivateFile(descriptor: descriptor, size: size, sha256: PrivateFile.hex(hash.finalize()))
        }
    }

    static func hex(_ digest: SHA256.Digest) -> String { digest.map { String(format: "%02x", $0) }.joined() }

    static func copy(of data: Data) throws -> PrivateFile {
        let writer = try Writer(maximum: max(1, data.count))
        try data.withUnsafeBytes { try writer.append($0) }
        return try writer.finish()
    }
    /// Copies a file from its present position to its end. The caller checks what kind of file it is.
    static func copy(from source: Int32, maximum: Int) throws -> PrivateFile {
        let writer = try Writer(maximum: maximum)
        try eachChunk(of: source) { try writer.append($0) }
        return try writer.finish()
    }
    static func copy(of file: URL, maximum: Int) throws -> PrivateFile {
        let source = open(file.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard source >= 0 else { throw UpdateError.invalidTransition }
        defer { close(source) }
        var node = stat()
        guard fstat(source, &node) == 0, node.st_mode & S_IFMT == S_IFREG, node.st_size <= maximum else { throw UpdateError.invalidTransition }
        return try copy(from: source, maximum: maximum)
    }

    /// Everything from the present position on, in pieces.
    static func eachChunk(of source: Int32, _ body: (UnsafeRawBufferPointer) throws -> Void) throws {
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: chunk, alignment: 16)
        defer { buffer.deallocate() }
        while true {
            let count = read(source, buffer.baseAddress, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw UpdateError.invalidTransition }
            if count == 0 { return }
            try body(UnsafeRawBufferPointer(rebasing: buffer[..<count]))
        }
    }
    static func write(_ bytes: UnsafeRawBufferPointer, to target: Int32) throws {
        var offset = 0
        while offset < bytes.count {
            let count = Darwin.write(target, bytes.baseAddress?.advanced(by: offset), min(bytes.count - offset, 1 << 30))
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw UpdateError.invalidTransition }
            offset += count
        }
    }

    func eachChunk(_ body: (UnsafeRawBufferPointer) throws -> Void) throws {
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: Self.chunk, alignment: 16)
        defer { buffer.deallocate() }
        var offset = 0
        while offset < size {
            let count = pread(descriptor, buffer.baseAddress, min(buffer.count, size - offset), off_t(offset))
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw UpdateError.invalidTransition }
            try body(UnsafeRawBufferPointer(rebasing: buffer[..<count]))
            offset += count
        }
    }
    /// For small content only.
    func data(maximum: Int) throws -> Data {
        guard size <= maximum else { throw UpdateError.archiveMismatch }
        var result = Data(capacity: size)
        try eachChunk { result.append(contentsOf: $0) }
        return result
    }

    #if DEBUG
    func overwriteForTest(at offset: Int, with data: Data) { _ = data.withUnsafeBytes { pwrite(descriptor, $0.baseAddress, $0.count, off_t(offset)) } }
    #endif

    /// Opens the content as an Apple Archive. `body` must read all of it; bytes after the archive are refused.
    /// With `sha256`, the bytes that the decoder reads must have this hash.
    func withDecoder<Result>(complete: Bool = true, sha256: String? = nil, _ body: (ArchiveStream) throws -> Result) throws -> Result {
        let reader = Reader(self)
        guard let bytes = ArchiveByteStream.customStream(instance: reader) else { throw FixtureArchiveError.io }
        defer { try? bytes.close() }
        guard let decoder = ArchiveStream.decodeStream(readingFrom: bytes, threadCount: 1) else { throw FixtureArchiveError.invalidFormat }
        var open = true
        defer { if open { try? decoder.close() } }
        let result = try body(decoder)
        if complete {
            guard reader.offset == size, sha256.map({ $0 == Self.hex(reader.hash.finalize()) }) ?? true else { throw FixtureArchiveError.invalidFormat }
            open = false
            try decoder.close()
        }
        return result
    }

    /// Hands the content out once, from start to end, and hashes it.
    private final class Reader: ArchiveByteStreamProtocol {
        private let file: PrivateFile
        private(set) var offset = 0, hash = SHA256()
        init(_ file: PrivateFile) { self.file = file }

        func read(into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
            let wanted = min(buffer.count, file.size - offset)
            guard wanted > 0 else { return 0 }
            while true {
                let count = pread(file.descriptor, buffer.baseAddress, wanted, off_t(offset))
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw FixtureArchiveError.io }
                hash.update(bufferPointer: UnsafeRawBufferPointer(rebasing: buffer[..<count]))
                offset += count
                return count
            }
        }
        // Reading anywhere else would escape the hash.
        func read(into buffer: UnsafeMutableRawBufferPointer, atOffset offset: Int64) throws -> Int { throw FixtureArchiveError.io }
        func seek(toOffset offset: Int64, relativeTo origin: FileDescriptor.SeekOrigin) throws -> Int64 { throw FixtureArchiveError.io }
        func write(from buffer: UnsafeRawBufferPointer) throws -> Int { throw FixtureArchiveError.io }
        func write(from buffer: UnsafeRawBufferPointer, atOffset offset: Int64) throws -> Int { throw FixtureArchiveError.io }
        func cancel() {}
        func close() throws {}
    }
}
