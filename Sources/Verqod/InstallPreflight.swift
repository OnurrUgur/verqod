import Foundation
import Darwin

/// Non-root MVP target preflight. "Eligible" is a convenience hint, NEVER
/// authorization to swap. A real helper must bind the signed running bundle,
/// stage, manifest, stable identities and actual OS permission at commit.
/// App Management/TCC may deny operations despite POSIX access() succeeding.
enum InstallPreflight {
    enum ManualReason: Equatable {
        case unsafePath, notOwnedByCurrentUser, parentNotWritable, readOnlyVolume, differentVolume, permissionDenied
    }
    enum Assessment: Equatable {
        case eligibleForFurtherVerification
        case manual(ManualReason)
    }
    static func inspect(_ url: URL) -> Assessment {
        guard url.isFileURL, url.pathExtension == "app", url.lastPathComponent.count > 4,
              getuid() == geteuid(), geteuid() != 0 else { return .manual(.unsafePath) }
        let app = url.standardizedFileURL
        guard app.path.utf8.elementsEqual(app.resolvingSymlinksInPath().standardizedFileURL.path.utf8),
              !app.path.split(separator:"/").contains("AppTranslocation") else { return .manual(.unsafePath) }
        let parent = app.deletingLastPathComponent()
        var target = stat(), directory = stat(), filesystem = statfs()
        guard lstat(app.path,&target) == 0, target.st_mode & S_IFMT == S_IFDIR,
              lstat(parent.path,&directory) == 0, directory.st_mode & S_IFMT == S_IFDIR,
              statfs(parent.path,&filesystem) == 0 else { return .manual(.unsafePath) }
        guard target.st_uid == geteuid() else { return .manual(.notOwnedByCurrentUser) }
        guard target.st_dev == directory.st_dev else { return .manual(.differentVolume) }
        guard filesystem.f_flags & UInt32(MNT_RDONLY) == 0 else { return .manual(.readOnlyVolume) }
        guard access(parent.path,W_OK | X_OK) == 0 else { return .manual(.parentNotWritable) }
        return .eligibleForFurtherVerification
    }
    /// Only caller-certified errors BEFORE an exchange, with the original
    /// signed app verified unchanged. Any ambiguous syscall/IO outcome must
    /// be reconciled against signed identities before dispatching fallback.
    static func beforeSwapFailure(_ code: Int32) -> Assessment? {
        switch code {
        case EACCES, EPERM: return .manual(.permissionDenied)
        case EROFS: return .manual(.readOnlyVolume)
        case EXDEV: return .manual(.differentVolume)
        default: return nil
        }
    }
}
