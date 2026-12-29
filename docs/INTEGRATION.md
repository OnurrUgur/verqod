# Integrate Verqod into a macOS Swift app

Verqod is a native Swift package for explicit, rootless macOS application updates. It is not a hosted update service, an MCP server, an application installer you can deploy unchanged, or a replacement for Apple signing and notarization.

## Run the working offline consumer

Use a checkout with macOS 14 or later and Swift 5.9 or later, without any real credentials or signing identity:

```sh
swift test
swift build -c release
swift run --package-path Examples/VerifierDemo
```

The [independent consumer example](../Examples/VerifierDemo) is a real Swift package importing the local `Verqod` library. It generates an ephemeral demonstration signing key, signs a toy manifest, verifies harmless bytes, and exercises an admission gate. It does not access a network feed, install an application or use a real vault. Expected output includes "Verified signed sample release 0.2.0" and "Admission gate waited for active work and safely reopened."

With your own Swift package, pin an exact version:

```swift
dependencies: [
    .package(url: "https://github.com/OnurrUgur/verqod.git", exact: "1.0.0")
],
targets: [
    .executableTarget(
        name: "MySample",
        dependencies: [.product(name: "Verqod", package: "verqod")]
    )
]
```

In Xcode, use **File → Add Package Dependencies**, enter `https://github.com/OnurrUgur/verqod.git`, choose an exact version and add the Verqod product to your target. See [Apple's guide](https://developer.apple.com/documentation/xcode/adding-package-dependencies-to-your-app/). Commit `Package.resolved`; do not follow a branch. To work on Verqod itself, use a local checkout with `.package(path: "../verqod")`.

## A real host integration is more than a package import

1. Define the immutable signed host policy (team, bundle identifier, version/build, executable and exact entitlement set) and the release authority's root public key. Compile an explicit stable HTTPS metadata origin for the exact authorization/manifest paths without redirects, separate from immutable release asset origin and manual download URL. Set bounded release bytes and SHA-256. The signed manifest expires in at most 30 days and root grant at most 90 days: reissue same immutable release with a higher sequence and new validity within the grant; rotate root-authorized grants only via higher epochs/new ranges. Do not place forever-valid metadata beside immutable binary assets or change same-version bytes. Use signed authorization and signed manifests; never trust values from a network response to configure roots.
2. Package and sign the distinct nested helper under the same Developer ID but its own verified identifier/provisioning profile and dedicated Data Protection Keychain group. Seal its final executable CDHash in the signed outer host. Keep application secrets and signing private keys separate.
3. Use a `VerqodHostClient` to check and prepare an offer independently of UI. A user must explicitly choose **Install & Restart**. Retain the manual signed install path for unauthorized, unsupported, non-writable or recovery-needed layouts.
4. Adopt an `UpdateAdmissionGate` across your own work queues, IPC and sensitive operations. Stop admitting new work only when the user chooses installation; finish active requests, persist valid app state, and complete authenticated handoff before normal exit. Do not claim success from an alert or downloaded bytes.
5. At candidate startup, prove real application health, not merely process existence, before reporting readiness; use the protected transaction/recovery state. Never silently reset a missing checkpoint or retry an ambiguous installation. Preserve protected recovery evidence; a future signed thin recovery artifact must match the actual installed build and verified current metadata, unlike an ordinary manual universal DMG.
6. Test a freshly built/signed dummy app from a clean checkout, including denial, profile mismatch, unsupported architecture, crash recovery, healthy restart and safe rollback. The first automatic path is for a supported native architecture; the Keynod integration plans arm64 first and retains its manual universal DMG.

Verqod is new, and no app in public use updates itself with it yet. See [what has been tested](../README.md#what-has-been-tested) and the [security policy](../SECURITY.md) before building a real distribution.

## Seal the configuration

Put the trust configuration in a `VerqodConfiguration` dictionary in the Info.plist of both the app and its helper, then sign them. The two dictionaries must be identical. Verqod refuses an update whose new version has none.

| Key | Type |
|---|---|
| `TeamID`, `HostBundleIdentifier`, `HostExecutable`, `HostVersion`, `HelperIdentifier` | String |
| `HostBuild`, `MinimumEpoch`, `MinimumSequence`, `MinimumLaunchableBuild` | Integer |
| `HostEntitlements` | Dictionary with the app's exact entitlements |
| `RootPublicKey` | String, Base64 of the 32-byte Ed25519 public key |
| `ReleaseBase`, `AssetPrefix`, `MetadataOrigin`, `AuthorizationURL`, `ManifestURL` | String |
| `ManualDownloadURL` | String, the page where people can download the app by hand |
| `AssetRedirectHosts` | Array of strings |

The app's Info.plist also needs `NativeUpdaterHelperCodeID`, the 40-character lowercase CDHash of the signed helper. Sign the helper first, write its CDHash, then sign the app without signing the helper again. A universal helper has two hashes, so there the value is a dictionary with the keys `arm64` and `x86_64`. Build the app and the helper for the same processors. `verqod seal` does all of this.

Other programs in `Contents/MacOS` need your team's signature and the hardened runtime. Verqod waits for your app to quit, not for them: stop them yourself before an update starts.

**Load your configuration with `VerqodConfiguration.sealedInRunningCode()`.** It reads this dictionary from the code signature, checks it against the running app and returns `nil` in a build without one, so a development build never updates. Verqod compares the dictionaries of the old and new versions; it cannot see different values that you hard-code.

## Use the ready-made helper

Name the helper app `VerqodHelper.app` with the executable `VerqodHelper`, link it with Verqod, and make this its whole `main.swift`:

```swift
import Verqod

await VerqodStockHelper.main()
```

## Run updates from your app

`VerqodUpdater` runs the app's side, in the order the helper expects. It uses the ready-made helper's update marker for you:

```swift
let updater: VerqodUpdater?
do { updater = try VerqodUpdater.sealed() }   // nil in a development build
catch { return showDownloadPage() }           // damaged app: do not open any data

switch updater?.launch() ?? .normal {      // first thing at launch
case .normal: startApp()
case .confirming:                          // this is the new version, still on trial
    let healthy = canReadMyData()          // read only: the old version may come back
    if await updater!.confirmLaunch(healthy: healthy) { startApp() } else { showRecovery() }
case .recovery: showRecovery()             // offer continueWithoutFinishing() and finishRecovery()
case .mustQuit: exit(0)                    // the app is being replaced right now
}
```

`launch()` also clears up an update that was interrupted. If `repair` is set afterwards, tell the user in one sentence: either the previous version was kept, or the update was finished. `.confirming` can therefore also follow a launch by hand.

The simplest user interface is the ready-made window. Add the `VerqodUI` product, then:

```swift
import VerqodUI

let updates = VerqodUpdateWindow(updater: updater!) { await store.saveAndReadBack() }
updates.checkForUpdates()                 // from "Check for Updates…"
updates.checkDaily()                      // optional
updates.showRecovery { startApp() }       // for .recovery
```

To draw your own: from a menu item, call `check()`, show the offer and, when the user agrees, `install(_:save:)`. Ask `updater.gate.admit()` before work that a restart must not interrupt, and `finish` it afterwards. Bind your view to `phase` and `problem`. When you use the ready-made parts, `verqod doctor` fails if they could not load your configuration; `--own-loader` is only for apps with their own helper program. The first update on each Mac needs `performProtectionOperation(.provision)` once, after a click by the user; macOS then asks for approval.

## Raise security floors safely

A new release may keep or raise `MinimumEpoch`, `MinimumSequence` and `MinimumLaunchableBuild`. Verqod refuses a release that lowers one, whose launchable floor is above its own build, or whose epoch or sequence floor the authorization installing it does not meet. These must stay exactly the same: `TeamID`, `HostExecutable`, `HostEntitlements`, `HelperIdentifier`, `RootPublicKey`, `ReleaseBase`, `AssetPrefix`, `MetadataOrigin`, `AuthorizationURL`, `ManifestURL` and `AssetRedirectHosts`. `verqod sign` compares them with the previous release and refuses a change.

A raised floor takes effect once the release is installed. If that update fails, the previous version is still restored. Protection against installing older releases comes from the protected checkpoint, not from `MinimumLaunchableBuild`.

## Preserve historical authorization across feed rotation

Archive each original root-signed authorization envelope and release-signed manifest envelope exactly as published, separate from the mutable stable pair. For example, a producer could retain `history/<product>/<channel>/epoch/<epoch>/authorization-<authorization-payload-sha256>.json` and `history/<product>/<channel>/epoch/<epoch>/manifest-<sequence>-<manifest-payload-sha256>.json` in an immutable public-evidence archive (not private key storage). Use SHA-256 of the canonical signed payload, record envelope hashes in the authenticated ledger, and retain the originals for clients that may have interrupted first-use setup. Do not point the current feed back at a stale grant or reset local checkpoints.

The explicit `resumeProvisioning` operation accepts exact historical authenticated evidence and independently matches the existing protected anchor; it is not ordinary fresh provisioning. The default `fetchCheckpointEvidence(for: .resumeProvisioning)` fetches only the configured current authorization URL. If that grant has rotated, this exact-resume operation rejects the mismatch; an independently reviewed host-specific historical retrieval/import could supply the original signed authorization bytes via the explicit helper operation, but the current Keynod UI does not offer that import. The separate explicitly authenticated `repairEvidence` operation supports a current valid authorization/manifest where the protected checkpoint permits it: a coordinator regression verifies that missing disk evidence with an intact previously advanced protected checkpoint can advance to the higher epoch/sequence while rejecting older replay. This is not first-time provisioning, nor signed integrated host/helper recovery proof. A real producer must test and document its supported interrupted-setup and repair workflow before production bootstrap. Never manually replace `Anchor/checkpoint.json` or the helper-only protected keychain state to resume setup.

## API documentation

Choose the Verqod scheme in Xcode and use **Product → Build Documentation**.
