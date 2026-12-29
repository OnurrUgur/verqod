import XCTest
import Darwin
@testable import Verqod

final class InstallPreflightTests: XCTestCase {
    func testWritableOwnedFixtureParentIsEligibleButNotCommitAuthorization() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("install-preflight-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let canonical = root.resolvingSymlinksInPath()
        let app = canonical.appendingPathComponent("Dummy.app")
        try fm.createDirectory(at: app, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        XCTAssertEqual(InstallPreflight.inspect(app), .eligibleForFurtherVerification)
        try fm.setAttributes([.posixPermissions: 0o500], ofItemAtPath: canonical.path)
        defer { try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: canonical.path) }
        XCTAssertEqual(InstallPreflight.inspect(app), .manual(.parentNotWritable))
    }
    func testSymlinkOrMissingOrWrongShapeNeverEligible() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("install-preflight-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let canonical = root.resolvingSymlinksInPath()
        let app = canonical.appendingPathComponent("Real.app")
        try fm.createDirectory(at: app, withIntermediateDirectories: false)
        let link = canonical.appendingPathComponent("Link.app")
        try fm.createSymbolicLink(at: link, withDestinationURL:app)
        XCTAssertEqual(InstallPreflight.inspect(link), .manual(.unsafePath))
        XCTAssertEqual(InstallPreflight.inspect(canonical.appendingPathComponent("Missing.app")), .manual(.unsafePath))
        XCTAssertEqual(InstallPreflight.inspect(canonical), .manual(.unsafePath))
    }
    func testKnownSwapPermissionFailuresBecomeManualOnlyBeforeSwap() {
        XCTAssertEqual(InstallPreflight.beforeSwapFailure(EACCES), .manual(.permissionDenied))
        XCTAssertEqual(InstallPreflight.beforeSwapFailure(EPERM), .manual(.permissionDenied))
        XCTAssertEqual(InstallPreflight.beforeSwapFailure(EROFS), .manual(.readOnlyVolume))
        XCTAssertEqual(InstallPreflight.beforeSwapFailure(EXDEV), .manual(.differentVolume))
        XCTAssertNil(InstallPreflight.beforeSwapFailure(EIO), "Ambiguous operation errors must not become manual before state reconciliation")
    }
}
