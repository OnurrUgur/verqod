import AppleArchive
import CryptoKit
import Darwin
import Foundation
import System

/// Bytes on disk that nothing else can reach: the file has no name, and its
/// content can't change after `finish()`. What was hashed is what is read later,
/// without holding a large archive in memory.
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

    /// Opens the content as an Apple Archive. `body` must read all of it; bytes after the archive are refused.
    func withDecoder<Result>(complete: Bool = true, _ body: (ArchiveStream) throws -> Result) throws -> Result {
        let copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
        guard copy >= 0 else { throw FixtureArchiveError.io }
        guard lseek(copy, 0, SEEK_SET) == 0, let bytes = ArchiveByteStream.fileStream(fd: FileDescriptor(rawValue: copy), automaticClose: false)
            else { close(copy); throw FixtureArchiveError.io }
        defer { try? bytes.close(); close(copy) }
        guard let decoder = ArchiveStream.decodeStream(readingFrom: bytes, threadCount: 1) else { throw FixtureArchiveError.invalidFormat }
        var open = true
        defer { if open { try? decoder.close() } }
        let result = try body(decoder)
        if complete {
            guard try bytes.seek(toOffset: 0, relativeTo: .current) == Int64(size) else { throw FixtureArchiveError.invalidFormat }
            open = false
            try decoder.close()
        }
        return result
    }
}
