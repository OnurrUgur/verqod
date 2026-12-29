import Foundation
import AppleArchive
import CryptoKit
import System
import Darwin

/// Restricted, uncompressed Apple Archive experiment. Not a general archive extractor or an install authorization.
enum FixtureArchiveError: Error, Equatable { case invalidFormat, unsafePath, unsupportedEntry, limitExceeded, io }
struct ArchiveLimits: Sendable {
    let maximumEntries: Int
    let maximumFileBytes: Int
    let maximumTotalBytes: Int
    /// No archive or limit may be larger, whatever a configuration says.
    static let ceiling = 2 * 1024 * 1024 * 1024
    static let production = Self(maximumEntries: 20_000, maximumFileBytes: ceiling, maximumTotalBytes: ceiling)
    static let fixture = Self(maximumEntries: 1024, maximumFileBytes: 16 * 1024 * 1024, maximumTotalBytes: 64 * 1024 * 1024)
}
struct ValidatedArchive: Sendable {
    enum Content: Equatable, Sendable { case folder, file(size: Int, sha256: String), link(String) }
    struct Entry: Sendable {
        let components: [String]
        let mode: UInt16
        let content: Content
        fileprivate init(components: [String], mode: UInt16, content: Content) { self.components = components; self.mode = mode; self.content = content }
        var path: String { components.joined(separator: "/") }
    }
    let root: String
    let entries: [Entry]
    private let source: PrivateFile
    fileprivate init(root: String, entries: [Entry], source: PrivateFile) { self.root = root; self.entries = entries; self.source = source }

    /// Goes through folders and files in order, without links. `content` hands
    /// over a file's bytes in pieces and checks them against the first reading.
    func replay(_ visit: (_ entry: Entry, _ content: ((UnsafeRawBufferPointer) throws -> Void) throws -> Void) throws -> Void) throws {
        try source.withDecoder { decoder in
            for entry in entries {
                guard let header = try decoder.readHeader(), case .string(_, let path)? = header.field(forKey: ArchiveHeader.FieldKey("PAT")),
                      path.utf8.elementsEqual(entry.path.utf8) else { throw FixtureArchiveError.invalidFormat }
                switch entry.content {
                case .link: continue
                case .folder: try visit(entry) { _ in }
                case .file(let size, let sha256):
                    var read = false
                    try visit(entry) { sink in
                        guard !read else { throw FixtureArchiveError.invalidFormat }
                        read = true
                        guard try AARFixtureReader.content(of: decoder, size: size, sink) == sha256 else { throw FixtureArchiveError.invalidFormat }
                    }
                    if !read { _ = try AARFixtureReader.content(of: decoder, size: size) { _ in } }
                }
            }
            guard try decoder.readHeader() == nil else { throw FixtureArchiveError.invalidFormat }
        }
    }
    /// One small file, such as an Info.plist.
    func data(of path: String, maximum: Int = 1 << 20) throws -> Data? {
        var result: Data?
        try replay { entry, content in
            guard entry.path == path, case .file(let size, _) = entry.content, size <= maximum else { return }
            var data = Data(capacity: size)
            try content { data.append(contentsOf: $0) }
            result = data
        }
        return result
    }
}

enum AARFixtureReader {
    private static let pat = ArchiveHeader.FieldKey("PAT"), typ = ArchiveHeader.FieldKey("TYP"), mod = ArchiveHeader.FieldKey("MOD"), dat = ArchiveHeader.FieldKey("DAT"), lnk = ArchiveHeader.FieldKey("LNK")
    static let maximumDepth = 32
    /// One file or folder name. Letters of any language are fine. Refused are
    /// separators, invisible characters, and spellings that a disk could store
    /// differently from how they are written here.
    static func validComponent(_ value: Substring) -> Bool {
        guard !value.isEmpty, value != ".", value != "..", value.utf8.count <= 255, value.utf8.last != 46, value.utf8.last != 32,
              value.utf8.allSatisfy({ ![0x2F, 0x3A, 0x5C, 0x25].contains($0) }) else { return false } // slash, colon, backslash, percent
        for scalar in value.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator: return false
            default: continue
            }
        }
        let text = String(value)
        return text.unicodeScalars.elementsEqual(text.precomposedStringWithCanonicalMapping.unicodeScalars) ||
            text.unicodeScalars.elementsEqual(text.decomposedStringWithCanonicalMapping.unicodeScalars)
    }
    /// Names that a Mac disk treats as the same get the same key. Creating
    /// files exclusively is the final word if a disk is stricter than this.
    static func collisionKey(_ path: String) -> String {
        path.precomposedStringWithCanonicalMapping.folding(options: .caseInsensitive, locale: nil).precomposedStringWithCanonicalMapping
    }
    private static func components(_ path: String, root: String) throws -> [String] {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard path.utf8.count <= 512, (1...maximumDepth).contains(parts.count), parts.allSatisfy(validComponent),
              let first = parts.first, first == root else { throw FixtureArchiveError.unsafePath }
        return parts.map(String.init)
    }
    /// A link may only stand for something inside its own framework, as in
    /// `Versions/Current -> A`. Its target goes down from the folder that holds
    /// the link, never up, so it can't reach another part of the app.
    static func validLink(_ components: [String], target: String) -> Bool {
        let steps = target.split(separator: "/", omittingEmptySubsequences: false)
        return components.dropFirst().dropLast().contains { $0.hasSuffix(".framework") && $0.utf8.count > 10 } &&
            target.utf8.count <= 512 && (1...maximumDepth).contains(steps.count) && steps.allSatisfy(validComponent)
    }
    /// Every link must lead, over at most a few other links, to a file or
    /// folder of the archive. Loops and dangling links are refused.
    private static func checkLinks(_ entries: [ValidatedArchive.Entry]) throws {
        var contents: [String: ValidatedArchive.Content] = [:]
        for entry in entries { contents[entry.path] = entry.content }
        for entry in entries {
            guard case .link(let target) = entry.content else { continue }
            var open = target.split(separator: "/").map(String.init), at = Array(entry.components.dropLast()), hops = 1
            while !open.isEmpty {
                at.append(open.removeFirst())
                switch contents[at.joined(separator: "/")] {
                case .folder: continue
                case .file: guard open.isEmpty else { throw FixtureArchiveError.unsafePath }
                case .link(let next):
                    hops += 1
                    guard hops <= 8 else { throw FixtureArchiveError.unsafePath }
                    at.removeLast()
                    open = next.split(separator: "/").map(String.init) + open
                case nil: throw FixtureArchiveError.unsafePath
                }
            }
        }
    }
    /// Reads the content of the current file in pieces and returns its hash.
    fileprivate static func content(of decoder: ArchiveStream, size: Int, _ sink: (UnsafeRawBufferPointer) throws -> Void) throws -> String {
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: max(1, min(size, PrivateFile.chunk)), alignment: 16)
        defer { buffer.deallocate() }
        var hash = SHA256(), left = size
        while left > 0 {
            let part = UnsafeMutableRawBufferPointer(rebasing: buffer[..<min(left, buffer.count)])
            try decoder.readBlob(key: dat, into: part)
            hash.update(bufferPointer: UnsafeRawBufferPointer(part))
            try sink(UnsafeRawBufferPointer(part))
            left -= part.count
        }
        return PrivateFile.hex(hash.finalize())
    }
    static func read(checked: CheckedArchive, root: String, limits: ArchiveLimits = .fixture, now: Int64) throws -> ValidatedArchive {
        try read(checked: checked.onDisk(), root: root, limits: limits, now: now)
    }
    static func read(checked: CheckedArchiveFile, root: String, limits: ArchiveLimits = .fixture, now: Int64) throws -> ValidatedArchive {
        do {
            let rootParts = try components(root, root: root)
            guard rootParts.count == 1, root.hasSuffix(".app"), checked.release.manifest.assetURL.hasSuffix(".aar"), checked.release.isFresh(at: now),
                  limits.maximumEntries > 0, (1...ArchiveLimits.ceiling).contains(limits.maximumFileBytes),
                  (1...ArchiveLimits.ceiling).contains(limits.maximumTotalBytes) else { throw FixtureArchiveError.invalidFormat }
            // No decompression stage: only raw Apple Archive, already authenticated and exact-size checked.
            // The hash of exactly the bytes that were decoded, not of what was once written.
            let entries = try checked.file.withDecoder(sha256: checked.release.manifest.sha256) { try decode($0, root: root, limits: limits) }
            return ValidatedArchive(root: root, entries: entries, source: checked.file)
        }
        catch let error as FixtureArchiveError { throw error }
        catch { throw FixtureArchiveError.invalidFormat }
    }
    private static func decode(_ decoder: ArchiveStream, root: String, limits: ArchiveLimits) throws -> [ValidatedArchive.Entry] {
        var entries: [ValidatedArchive.Entry] = [], seen = Set<String>(), directories = Set<String>(), total = 0, files = 0
        while let header = try decoder.readHeader() {
            guard entries.count < limits.maximumEntries else { throw FixtureArchiveError.limitExceeded }
            let keys = Set(header.fieldKey)
            guard keys.count == header.count,
                  case .string(_, let path)? = header.field(forKey: pat),
                  case .uint(_, let type)? = header.field(forKey: typ),
                  case .uint(_, let mode)? = header.field(forKey: mod) else { throw FixtureArchiveError.invalidFormat }
            let parts = try components(path, root: root)
            guard seen.insert(collisionKey(path)).inserted else { throw FixtureArchiveError.unsafePath }
            if parts.count == 1 {
                guard entries.isEmpty, type == UInt64(ArchiveHeader.EntryType.directory.rawValue) else { throw FixtureArchiveError.unsafePath }
            } else {
                guard directories.contains(parts.dropLast().joined(separator: "/")) else { throw FixtureArchiveError.unsafePath }
            }
            switch type {
            case UInt64(ArchiveHeader.EntryType.directory.rawValue):
                guard keys == [pat, typ, mod], mode == 0o755 else { throw FixtureArchiveError.unsupportedEntry }
                directories.insert(path)
                entries.append(.init(components: parts, mode: UInt16(mode), content: .folder))
            case UInt64(ArchiveHeader.EntryType.regularFile.rawValue):
                guard keys == [pat, typ, mod, dat], mode == 0o644 || mode == 0o755,
                      case .blob(_, let size, _)? = header.field(forKey: dat) else { throw FixtureArchiveError.unsupportedEntry }
                guard size <= UInt64(limits.maximumFileBytes), size <= UInt64(limits.maximumTotalBytes - total) else { throw FixtureArchiveError.limitExceeded }
                // Decoder is an SDK parser; malformed input must throw.
                let sha256 = try content(of: decoder, size: Int(size)) { _ in }
                total += Int(size); files += 1
                entries.append(.init(components: parts, mode: UInt16(mode), content: .file(size: Int(size), sha256: sha256)))
            case UInt64(ArchiveHeader.EntryType.link.rawValue):
                guard keys == [pat, typ, mod, lnk], mode == 0o755, case .string(_, let target)? = header.field(forKey: lnk) else { throw FixtureArchiveError.unsupportedEntry }
                guard validLink(parts, target: target) else { throw FixtureArchiveError.unsafePath }
                entries.append(.init(components: parts, mode: UInt16(mode), content: .link(target)))
            default: throw FixtureArchiveError.unsupportedEntry
            }
        }
        guard entries.count >= 2, files > 0 else { throw FixtureArchiveError.invalidFormat }
        try checkLinks(entries)
        return entries
    }
}

/// Only creates a random private fixture directory under OS temp; never writes to an installed application path.
struct FixtureStage {
    let root: URL
    private let app: URL
    private let device: dev_t
    private let inode: ino_t
    /// Recheck fixture root identity before inspection; a path is never production installation authority.
    func verifiedAppURL() throws -> URL {
        var info = stat()
        guard root.path.withCString({ lstat($0, &info) }) == 0, (info.st_mode & S_IFMT) == S_IFDIR, info.st_uid == getuid(), info.st_dev == device, info.st_ino == inode else { throw FixtureArchiveError.unsafePath }
        return app
    }
    /// Verify every entry, mode, file byte and absence of additional entries
    /// using descriptor-relative nofollow opens. This binds a point-in-time
    /// stage observation back to the already signed archive, not just an app
    /// with the same version. Still recheck before and after the actual swap.
    func verifyExactContents(_ archive:ValidatedArchive) throws {
        _=try verifiedAppURL()
        let dir=open(root.path,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dir>=0 else {throw FixtureArchiveError.unsafePath}
        defer{close(dir)}
        var s=stat()
        guard fstat(dir,&s)==0,s.st_dev==device,s.st_ino==inode,s.st_mode & 0o7777==0o700,s.st_uid==getuid()
            else {throw FixtureArchiveError.unsafePath}
        func names(_ fd:Int32)throws->Set<String> {
            let copy=dup(fd)
            guard copy>=0 else {throw FixtureArchiveError.io}
            guard let d=fdopendir(copy) else {close(copy);throw FixtureArchiveError.io}
            defer{closedir(d)}
            var result=Set<String>()
            errno=0
            while let ptr=readdir(d) {
                let n=Int(ptr.pointee.d_namlen)
                let name=withUnsafeBytes(of:&ptr.pointee.d_name){String(decoding:$0.prefix(n),as:UTF8.self)}
                if name != "." && name != ".." {
                    guard result.insert(name).inserted else {throw FixtureArchiveError.unsafePath}
                }
                errno=0
            }
            guard errno==0 else{throw FixtureArchiveError.io}
            return result
        }
        guard try names(dir)==Set([archive.root]) else{throw FixtureArchiveError.unsafePath}
        var children:[String:Set<String>]=[:]
        for entry in archive.entries where entry.components.count>1 {
            let parent=entry.components.dropLast().joined(separator:"/")
            if let leaf=entry.components.last {children[parent,default:[]].insert(leaf)}
        }
        for entry in archive.entries {
            guard let leaf=entry.components.last else{throw FixtureArchiveError.unsafePath}
            let parent=try Self.openParent(rootFD:dir,components:entry.components)
            defer{close(parent)}
            if case .link(let target)=entry.content {
                guard Self.linkTarget(leaf,in:parent)==target else{throw FixtureArchiveError.unsafePath}
                continue
            }
            let flags=O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | (entry.content == .folder ? O_DIRECTORY:0)
            let fd=openat(parent,leaf,flags)
            guard fd>=0 else {throw FixtureArchiveError.unsafePath}
            defer{close(fd)}
            var st=stat()
            guard fstat(fd,&st)==0,st.st_uid==getuid(),st.st_mode & 0o7777==mode_t(entry.mode) else{
                throw FixtureArchiveError.unsafePath
            }
            if case .file(let size,let sha256)=entry.content {
                guard st.st_mode & S_IFMT==S_IFREG,st.st_nlink==1,st.st_size==size else{throw FixtureArchiveError.unsafePath}
                var hash=SHA256(),count=0
                try PrivateFile.eachChunk(of:fd){hash.update(bufferPointer:$0);count+=$0.count}
                var after=stat()
                guard count==size,PrivateFile.hex(hash.finalize())==sha256,fstat(fd,&after)==0,after.st_dev==st.st_dev,after.st_ino==st.st_ino,
                      after.st_size==st.st_size,after.st_mode==st.st_mode else {throw FixtureArchiveError.invalidFormat}
            } else {
                guard st.st_mode & S_IFMT==S_IFDIR,
                      try names(fd)==(children[entry.components.joined(separator:"/")] ?? []) else{
                    throw FixtureArchiveError.unsafePath
                }
            }
        }
        _=try verifiedAppURL()
    }
    /// Called only by the authenticated terminal transaction coordinator.
    /// Remove the .app suffix from the exact engine-created retained copy so
    /// LaunchServices is less likely to discover it. No recursive deletion;
    /// preserve evidence on a conflict or uncertainty.
    func retireRetainedBundle(expectedDevice:UInt64,expectedInode:UInt64)throws->URL {
        guard root.lastPathComponent.hasPrefix(UpdateLeftovers.prefix),
              app.pathExtension=="app",try verifiedAppURL()==app else{throw FixtureArchiveError.unsafePath}
        let fd=open(root.path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
        guard fd>=0 else{throw FixtureArchiveError.unsafePath}
        defer{close(fd)}
        var directory=stat(),retained=stat()
        let old=app.lastPathComponent,retired="retained.verqod"
        guard fstat(fd,&directory)==0,directory.st_dev==device,directory.st_ino==inode,
              directory.st_uid==geteuid(),directory.st_mode&0o7777==0o700,
              fstatat(fd,old,&retained,AT_SYMLINK_NOFOLLOW)==0,retained.st_mode&S_IFMT==S_IFDIR,
              retained.st_uid==geteuid(),UInt64(retained.st_dev)==expectedDevice,UInt64(retained.st_ino)==expectedInode,
              renameatx_np(fd,old,fd,retired,UInt32(RENAME_EXCL))==0 else{throw FixtureArchiveError.unsafePath}
        var actual=stat()
        guard fstatat(fd,retired,&actual,AT_SYMLINK_NOFOLLOW)==0,actual.st_mode&S_IFMT==S_IFDIR,
              actual.st_dev==retained.st_dev,actual.st_ino==retained.st_ino,
              fsync(fd)==0,fcntl(fd,F_FULLFSYNC)==0 else{throw FixtureArchiveError.io}
        return root.appendingPathComponent(retired)
    }

    func appendingPathComponent(_ path: String) -> URL { app.appendingPathComponent(path) }
    /// The exact text of a link that this user owns; nil for anything else.
    private static func linkTarget(_ name:String,in folder:Int32)->String? {
        var before=stat(),after=stat(),buffer=[UInt8](repeating:0,count:1024)
        guard fstatat(folder,name,&before,AT_SYMLINK_NOFOLLOW)==0,before.st_mode & S_IFMT==S_IFLNK,
              before.st_uid==getuid(),before.st_nlink==1 else{return nil}
        let count=buffer.withUnsafeMutableBytes{readlinkat(folder,name,$0.baseAddress,$0.count)}
        guard count>0,count<buffer.count,fstatat(folder,name,&after,AT_SYMLINK_NOFOLLOW)==0,
              after.st_dev==before.st_dev,after.st_ino==before.st_ino else{return nil}
        return String(bytes:buffer.prefix(count),encoding:.utf8)
    }
    private static func openParent(rootFD: Int32, components: [String]) throws -> Int32 {
        var fd = dup(rootFD)
        guard fd >= 0 else { throw FixtureArchiveError.io }
        for parent in components.dropLast() {
            let next = parent.withCString { openat(fd, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
            close(fd)
            guard next >= 0 else { throw FixtureArchiveError.io }
            fd = next
        }
        return fd
    }
    static func create(from archive: ValidatedArchive, failAfterEntries: Int? = nil, onFixtureCreated: ((URL) -> Void)? = nil) throws -> FixtureStage {
        try createInParent(from:archive,parent:FileManager.default.temporaryDirectory.resolvingSymlinksInPath(),
                           namePrefix:"native-updater-archive-fixture-",failAfterEntries:failAfterEntries,onFixtureCreated:onFixtureCreated)
    }
    /// Only after rootless target preflight. This stage is in the same parent
    /// filesystem, not an authorization to change the installed bundle.
    static func createSameVolume(from archive:ValidatedArchive,installed:URL,product:String) throws -> FixtureStage {
        guard InstallPreflight.inspect(installed) == .eligibleForFurtherVerification else { throw FixtureArchiveError.unsafePath }
        var current=stat()
        guard lstat(installed.path,&current)==0,current.st_mode & S_IFMT==S_IFDIR else { throw FixtureArchiveError.unsafePath }
        let stage=try createInParent(from:archive,parent:installed.deletingLastPathComponent().standardizedFileURL,
                                     namePrefix:UpdateLeftovers.stagePrefix(product:product),failAfterEntries:nil,onFixtureCreated:nil)
        guard stage.device==current.st_dev else { throw FixtureArchiveError.unsafePath }
        return stage
    }
    private static func createInParent(from archive:ValidatedArchive,parent:URL,namePrefix:String,
        failAfterEntries:Int?,onFixtureCreated:((URL)->Void)?) throws -> FixtureStage {
        let name=namePrefix+UUID().uuidString
        let stage=parent.appendingPathComponent(name,isDirectory:true)
        let parentFD=open(parent.path,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parentFD>=0 else {throw FixtureArchiveError.io}
        defer{close(parentFD)}
        guard mkdirat(parentFD,name,0o700)==0 else {throw FixtureArchiveError.io}
        let rootFD=openat(parentFD,name,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard rootFD>=0 else {throw FixtureArchiveError.io}
        defer{close(rootFD)}
        var identity = stat()
        guard fchmod(rootFD, 0o700) == 0, fstat(rootFD, &identity) == 0, identity.st_uid == getuid(), (identity.st_mode & S_IFMT) == S_IFDIR, (identity.st_mode & 0o777) == 0o700 else { throw FixtureArchiveError.io }
        var created: [ValidatedArchive.Entry] = []
        var success = false
        defer {
            if !success {
                // Undo only recorded creations, descriptor-relative; never recursively delete a replacement URL.
                for entry in created.reversed() {
                    guard let leaf = entry.components.last, let fd = try? openParent(rootFD: rootFD, components: entry.components) else { continue }
                    _ = leaf.withCString { unlinkat(fd, $0, entry.content == .folder ? AT_REMOVEDIR : 0) }
                    close(fd)
                }
                var current = stat()
                if stage.path.withCString({ lstat($0, &current) }) == 0, (current.st_mode & S_IFMT) == S_IFDIR,
                   current.st_dev == identity.st_dev, current.st_ino == identity.st_ino {
                    _ = stage.path.withCString { rmdir($0) } // non-recursive, refuse nonempty or symlink
                }
            }
        }
        onFixtureCreated?(stage)
        func place(_ entry: ValidatedArchive.Entry, _ make: (_ folder: Int32, _ name: String) throws -> Void) throws {
            guard let leaf = entry.components.last else { throw FixtureArchiveError.unsafePath }
            let folder = try openParent(rootFD: rootFD, components: entry.components)
            defer { close(folder) }
            try make(folder, leaf)
            if let fail = failAfterEntries, created.count == fail { throw FixtureArchiveError.io }
        }
        try archive.replay { entry, content in
            try place(entry) { folder, name in
                if entry.content == .folder {
                    guard mkdirat(folder, name, mode_t(0o700)) == 0 else { throw FixtureArchiveError.io }
                    created.append(entry)
                    let new = openat(folder, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                    guard new >= 0 else { throw FixtureArchiveError.io }
                    defer { close(new) }
                    var info = stat()
                    guard fchmod(new, mode_t(entry.mode)) == 0, fstat(new, &info) == 0, info.st_uid == getuid(), (info.st_mode & 0o777) == mode_t(entry.mode) else { throw FixtureArchiveError.io }
                } else {
                    let file = openat(folder, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
                    guard file >= 0 else { throw FixtureArchiveError.io }
                    created.append(entry)
                    defer { close(file) }
                    try content { try PrivateFile.write($0, to: file) }
                    guard fchmod(file, mode_t(entry.mode)) == 0, fsync(file) == 0 else { throw FixtureArchiveError.io }
                }
            }
        }
        // Links come last, so nothing is ever written through one.
        for entry in archive.entries {
            guard case .link(let target) = entry.content else { continue }
            try place(entry) { folder, name in
                guard symlinkat(target, folder, name) == 0 else { throw FixtureArchiveError.io }
                created.append(entry)
            }
        }
        // Each folder once, when it is complete; the full flush below then
        // makes the disk write out everything handed to it so far.
        for entry in archive.entries where entry.content == .folder {
            let folder = try openParent(rootFD: rootFD, components: entry.components + [""])
            defer { close(folder) }
            guard fsync(folder) == 0 else { throw FixtureArchiveError.io }
        }
        let result = FixtureStage(root: stage, app: stage.appendingPathComponent(archive.root, isDirectory: true), device: identity.st_dev, inode: identity.st_ino)
        guard fsync(rootFD)==0,fcntl(rootFD,F_FULLFSYNC)==0,fsync(parentFD)==0,fcntl(parentFD,F_FULLFSYNC)==0 else { throw FixtureArchiveError.io }
        _ = try result.verifiedAppURL()
        try result.verifyExactContents(archive)
        success = true
        return result
    }
}
