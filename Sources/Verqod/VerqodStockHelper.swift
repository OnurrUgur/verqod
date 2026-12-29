import Foundation
import Security
import Darwin

extension VerqodConfiguration {
    /// Names the stock helper app must have inside `Contents/Helpers`.
    public static let stockHelperName = "VerqodHelper.app", stockHelperExecutable = "VerqodHelper"

    /// Reads the configuration sealed in the running app or helper.
    ///
    /// Returns nil when there is none, as in a development build, so updates
    /// stay off. Throws when the signature is broken or the configuration can't be
    /// used. Don't open user data then: this may be a damaged or half-replaced
    /// app. Offer the download page instead. The values come from the code signature, not from the Info.plist on disk.
    public static func sealedInRunningCode() throws -> VerqodConfiguration? {
        var code: SecCode?, staticCode: SecStaticCode?, info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { throw UpdateError.invalidSignature }
        let validity = SecCodeCheckValidity(code, [], nil)
        if validity == errSecCSUnsigned { return nil } // a plain development build
        guard validity == errSecSuccess, SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let values = info as? [String: Any] else { throw UpdateError.invalidSignature }
        guard let plist = values[kSecCodeInfoPList as String] as? [String: Any] else { return nil }
        guard let configuration = try sealed(in: plist, runningOS: ProcessInfo.processInfo.operatingSystemVersion) else { return nil }
        if plist["CFBundleIdentifier"] as? String == configuration.hostPolicy.bundleID {
            // The exact Developer ID identity, before the app contacts anything.
            _ = try ApplicationBundleVerifier.verify(at: Bundle.main.bundleURL.resolvingSymlinksInPath(), policy: configuration.hostPolicy)
        }
        return configuration
    }

    static func sealed(in plist: [String: Any], runningOS os: OperatingSystemVersion) throws -> VerqodConfiguration? {
        guard let raw = plist["VerqodConfiguration"] else { return nil }
        guard let values = raw as? [String: Any], IntegrationDiagnostics.missingKeys(values).isEmpty,
              let manual = values["ManualDownloadURL"] as? String,
              let root = (values["RootPublicKey"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let entitlements = IntegrationDiagnostics.entitlements(values["HostEntitlements"] as? [String: Any] ?? [:])
            else { throw UpdateError.invalidConfiguration }
        func text(_ key: String) -> String { values[key] as? String ?? "" }
        func number(_ key: String) -> UInt64 { values[key] as? UInt64 ?? 0 }
        let host = try ApplicationBundlePolicy(teamID: text("TeamID"), bundleID: text("HostBundleIdentifier"), version: text("HostVersion"),
                                               build: number("HostBuild"), executable: text("HostExecutable"), entitlements: entitlements)
        // Only the app it describes, at this exact version, or its helper may use it.
        switch plist["CFBundleIdentifier"] as? String {
        case text("HelperIdentifier"): break
        case host.bundleID:
            guard plist["CFBundleShortVersionString"] as? String == host.version, plist["CFBundleVersion"] as? String == String(host.build),
                  plist["CFBundleExecutable"] as? String == host.executable else { throw UpdateError.invalidConfiguration }
        default: throw UpdateError.invalidConfiguration
        }
        return try VerqodConfiguration(
            hostPolicy: host, officialBuild: true, rootPublicKey: root, minimumEpoch: number("MinimumEpoch"),
            minimumSequence: number("MinimumSequence"), minimumLaunchableBuild: number("MinimumLaunchableBuild"),
            runningOS: "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)", releaseBase: text("ReleaseBase"),
            assetPrefix: text("AssetPrefix"), maximumAssetBytes: ArchiveLimits.production.maximumTotalBytes,
            authorizationEndpoint: text("AuthorizationURL"), manifestEndpoint: text("ManifestURL"), manualReleaseURL: manual,
            redirectHosts: Set(values["AssetRedirectHosts"] as? [String] ?? []), helperName: stockHelperName,
            helperExecutable: stockHelperExecutable, helperIdentifier: text("HelperIdentifier"), metadataOrigin: text("MetadataOrigin"))
    }
}

/// The whole program of a helper app. Its `main.swift` is two lines:
///
///     import Verqod
///     await VerqodStockHelper.main()
///
/// The app must use `VerqodUpdateMarker.standard(product:)`.
public enum VerqodStockHelper {
    /// Exit codes the app may read. They describe, but never prove, an outcome.
    public enum ExitCode: Int32, Sendable { case done = 0, unprovisioned = 10, repairRequired = 11, needsRecovery = 74, refused = 78 }

    @MainActor public static func main() async -> Never { exit(await run(CommandLine.arguments).rawValue) }

    @MainActor static func run(_ arguments: [String]) async -> ExitCode {
        do {
            guard let configuration = try VerqodConfiguration.sealedInRunningCode(),
                  Bundle.main.bundleIdentifier == configuration.helperIdentifier else { return .refused }
            let product = configuration.hostPolicy.bundleID
            let anchor = try VerqodUpdateMarker.supportRoot().appendingPathComponent("Verqod").appendingPathComponent(product).appendingPathComponent("Anchor")
            // Reads only. Setting up or repairing protected state needs the app and the user.
            if arguments.count == 2, arguments[1] == "--checkpoint-status" {
                switch VerqodHelperRuntime.checkpointStatus(configuration: configuration, anchorDirectory: anchor) {
                case .ready: return .done
                case .unprovisioned: return .unprovisioned
                case .repairRequired: return .repairRequired
                case .unavailable: return .refused
                }
            }
            if arguments.count == 6, arguments[2] == "--verqod-checkpoint-control" {
                let status = await VerqodHelperRuntime.runCheckpointControl(configuration: configuration, anchorDirectory: anchor, arguments: arguments)
                return ExitCode(rawValue: status) ?? .needsRecovery
            }
            guard arguments.count == 4, let transaction = UUID(uuidString: arguments[2]) else { return .refused }
            let marker = try VerqodUpdateMarker.standard(product: product)
            let lease = try marker.claimHelper(transaction: transaction)
            defer { withExtendedLifetime(lease) {} }
            switch await VerqodHelperRuntime.run(configuration: configuration, anchorDirectory: anchor, arguments: arguments) {
            case .committed, .restoredPrior:
                // Only this finished transaction may reopen the app for updates.
                return (try? marker.finish(transaction: transaction)) == true ? .done : .needsRecovery
            case .refusedBeforeInstall: return .refused
            case .needsRecovery: return .needsRecovery
            }
        } catch { return .refused }
    }
}
