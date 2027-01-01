# Verqod: a rootless, dependency-free macOS auto-update library for Swift apps

[![Verqod — The next version starts here. Native in-app updates for macOS.](docs/assets/verqod-banner.png)](https://xsphyrex.com/verqod/)

[Website](https://xsphyrex.com/verqod/) · [Integration guide](docs/INTEGRATION.md) · [GitHub releases](https://github.com/OnurrUgur/verqod/releases)

[![Swift CI](https://github.com/OnurrUgur/verqod/actions/workflows/ci.yml/badge.svg)](https://github.com/OnurrUgur/verqod/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platform: macOS 14+](https://img.shields.io/badge/platform-macOS%2014%2B-lightgrey)
![Swift 5.9+](https://img.shields.io/badge/Swift-5.9%2B-orange)

**Verqod is an open-source Swift package that adds secure, user-approved in-app updates to macOS apps distributed outside the Mac App Store.** It verifies signed release metadata, the downloaded archive, and Apple code signing and notarization, then replaces and restarts the app without asking for an administrator password. It has no third-party package dependencies, no background daemon and no telemetry.

> **Status: 1.0, a young project.** The API is stable and follows semantic versioning. Verqod has updated signed and notarized test apps over the internet, and [Keynod](https://github.com/OnurrUgur/keynod) ships with it since 0.6.0. But **no update has reached an app in public use yet, nobody has tried an automatic installation on a real Intel Mac, and no independent company has audited it**. Try it with a test build of your own app first, and always offer a manual download too. See [what has been tested](#what-has-been-tested), [known limitations](#known-limitations) and [how to report a problem](#report-a-problem).

[Quick start](#quick-start) · [How it works](#how-it-works) · [Add it to your app](#add-verqod-to-your-app) · [Verqod or Sparkle?](#verqod-or-sparkle) · [FAQ](#frequently-asked-questions) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## What Verqod does

- **Signed release authorization.** An offline Ed25519 root key authorizes a separate online release key for a limited range of releases. A release needs a valid signed manifest; a version number alone is never trusted.
- **Rollback and replay protection.** A protected checkpoint in the macOS Data Protection Keychain records the newest accepted release. Older or replayed metadata is refused.
- **Apple platform checks.** The Team ID, bundle identifier, exact entitlements, code signature and notarization of the new app are verified before it is installed.
- **No administrator rights.** Verqod updates apps the current user can already replace. Anything else falls back to your signed manual download instead of asking for elevated privileges.
- **Clean shutdown.** `UpdateAdmissionGate` stops new sensitive work and waits for running work to finish before the app restarts.
- **Health check and rollback.** The new version must prove it started correctly. When the failure is certain, the previous version is restored. When the outcome is unclear, Verqod stops and asks for recovery instead of guessing.
- **Small and auditable.** Pure Swift on Apple system frameworks, with an empty `dependencies` list that CI enforces.

## Who it is for

Verqod is for developers of native macOS apps in Swift (SwiftUI or AppKit) who distribute with a Developer ID, outside the Mac App Store, and want a small update path they can read and audit. It was written for [Keynod](https://github.com/OnurrUgur/keynod), an open-source secrets vault for macOS, where an updater must never widen access to user secrets. Verqod does not depend on Keynod.

## Requirements

| | |
|---|---|
| macOS | 14 Sonoma or later |
| Swift | 5.9 or later |
| Distribution | Developer ID signed and notarized app, outside the Mac App Store |
| Processor | Apple silicon, Intel, or universal apps |
| Dependencies | None beyond Apple system frameworks |

## Quick start

Try the verifier offline. You need no Apple certificate, and nothing is installed:

```sh
git clone https://github.com/OnurrUgur/verqod.git
cd verqod
swift run --package-path Examples/VerifierDemo
```

Expected output:

```text
Verified signed sample release 0.2.0, 15 harmless bytes.
Admission gate waited for active work and safely reopened.
```

The demo signs a toy manifest with a temporary key, verifies a harmless payload, and shows the admission gate waiting for active work. Run the tests with `swift test`.

## Add Verqod to your app

In Xcode, choose **File → Add Package Dependencies**, enter `https://github.com/OnurrUgur/verqod.git` and select an exact version. With Swift Package Manager:

```swift
dependencies: [
    .package(url: "https://github.com/OnurrUgur/verqod.git", exact: "1.0.0")
],
targets: [
    .executableTarget(
        name: "MyApp",
        dependencies: [.product(name: "Verqod", package: "verqod")]
    )
]
```

Pin an exact version, so that a new Verqod reaches your users only after you tested it. The [upgrade guide](docs/UPGRADING.md) says what to do for each version.

A check from the host app looks like this:

```swift
import Verqod

func checkForUpdates(configuration: VerqodConfiguration) async throws {
    let client = VerqodHostClient(configuration: configuration)
    switch try await client.check() {
    case .available(let offer):
        print("Version \(offer.version) is available (\(offer.downloadBytes) bytes)")
        // Ask the user, then let VerqodUpdater or VerqodUpdateWindow install it.
    case .upToDate, .noInstallableUpdate:
        print("No newer version to install")
    case .requiresNewerOS(let minimum):
        print("The update needs macOS \(minimum)")
    }
}
```

Adding the package is only the first step. A working updater also needs a separately signed helper app inside your app, your own signing keys and a hosted metadata feed. The `verqod` tool below makes these, and the [integration guide](docs/INTEGRATION.md) explains each part.

### Set up your app

The `verqod` tool in this repository does the setup. Build it once with `swift build -c release`; the ready-made helper is built with it. For a universal app, add `--arch arm64 --arch x86_64`, which needs Xcode, and start the tool from the folder that `swift build -c release --arch arm64 --arch x86_64 --show-bin-path` prints.

> **Not in 1.0.0 yet.** `verqod setup` and `verqod release` are only on the `main` branch. Their tests pretend to be GitHub and Apple; no real release has been made with them. With 1.0.0, use the separate commands.

**With GitHub, one command does it.** Build your app, then run this in your app's repository:

```sh
path/to/verqod/.build/release/verqod setup build/MyApp.app
```

It asks where to keep the two keys, shows what it will make and waits for your yes. Then it makes the keys, `verqod.json`, a public repository for the update information with GitHub Pages, and the first authorization. It tells you which profile to make at Apple, and checks the file you download. You can stop at any time and run it again. Continue with [Check your app](#check-your-app) and [Release with one command](#release-with-one-command).

The rest of this section does the same by hand, for other hosts.

**1. Make two keys.** The root key stays offline, for example on a removable disk; the release key signs everyday releases. Choose two places outside every Git repository:

```sh
ROOT_KEY="/Volumes/Offline/myapp-root"
RELEASE_KEY="$HOME/keys/myapp-release"
swift run -c release verqod keygen --output "$ROOT_KEY"
swift run -c release verqod keygen --output "$RELEASE_KEY"
```

Each command prints a public key. Only these public halves go into other commands. The key files themselves are not encrypted: store them where only you can read them, and never commit them.

**2. Write down your choices.** Use the public key of the **root** key here. `init` writes `verqod.json`, which holds no secret:

```sh
ROOT_PUBLIC_KEY="paste the public key of the root key"
swift run -c release verqod init --team ABCDE12345 --app-id com.example.MyApp \
  --root-public-key "$ROOT_PUBLIC_KEY" --metadata https://updates.example.com/myapp/ \
  --releases https://github.com/me/myapp/releases/download/ --download-page https://example.com/myapp
```

**3. Seal your built app.** `verqod seal` puts the helper and the configuration into a copy of it and signs both with your Developer ID certificate:

```sh
swift run -c release verqod seal build/MyApp.app --plan verqod.json --identity "Developer ID Application" \
  --helper-profile Helper.provisionprofile --output signed
```

You need one thing from Apple's developer website: a Developer ID provisioning profile for the helper's identifier, which `init` prints. In the app itself, use `VerqodUpdater`, and `VerqodUpdateWindow` from the `VerqodUI` library for a finished window in English and Turkish; the [sample app](Examples/SampleApp) shows every step in one file.

### Check your app

`verqod doctor` looks at a built app and says what is still missing:

```sh
swift run verqod doctor path/to/MyApp.app
```

It works offline, changes nothing and needs no keys. Add `--json` for scripts. It ends with the update engine's own verdict on the app and its helper, and lists what it could not check, such as notarization and your live feed.

### Make the update archive

After you sign, notarize and staple the app, `verqod pack` writes the archive for a release:

```sh
swift run -c release verqod pack path/to/MyApp.app --output releases
```

It prints the size, SHA-256 and address that the release manifest needs. Before writing, it unpacks the archive and runs doctor on the copy.

### Sign the update feed

Let the release key sign for up to 90 days, then sign each release for up to 30 days. Here you need the public key of the **release** key:

```sh
RELEASE_PUBLIC_KEY="paste the public key of the release key"
swift run -c release verqod authorize --product com.example.MyApp --root-key "$ROOT_KEY" \
  --release-public-key "$RELEASE_PUBLIC_KEY" --feed feed
swift run -c release verqod sign releases/MyApp-1.2.0.aar --release-key "$RELEASE_KEY" --feed feed
```

`authorize` prepares the authorization; `sign` writes both feed files. Upload `authorization.json` and `manifest.json` together. Keep the `history` folder safe: it decides the next numbers and stops a release that installed apps would refuse. Key files are not encrypted, so store them where only you can read them.

Both signatures end, so that nobody can offer an old release forever. When the manifest has ended, installed apps find no updates until you renew it:

```sh
swift run -c release verqod renew --release-key "$RELEASE_KEY" --feed feed   # every few weeks, then upload both files
swift run -c release verqod status --plan verqod.json                        # exit code 1 when something ends within 10 days
```

`status --plan` reads your published feed and needs no key. Copy [feed-watch.yml](Examples/feed-watch.yml) into your app's repository, and GitHub checks the feed every day and mails you when the job fails. `renew` can't go past the end of the authorization; for that, run `authorize` with the root key.

### Release with one command

> **Not in 1.0.0 yet.** `verqod setup` and `verqod release` are only on the `main` branch. Their tests pretend to be GitHub and Apple; no real release has been made with them. With 1.0.0, use the separate commands.

With GitHub Releases and a feed folder in a Git repository, such as one that GitHub Pages publishes, `verqod release` does all of the above for a new version. Tag the commit you built and push the tag, then run:

```sh
path/to/verqod/.build/release/verqod release build/MyApp.app
```

Without `verqod setup`, add `--helper-profile`, `--notary-profile`, `--release-key` and `--feed` yourself.

It seals and notarizes the app, packs it, uploads a **draft** release with the archive and a zip for new users, and tries the signature on a copy of the feed. Then it asks once. After your yes it publishes the release, signs the feed, pushes it and waits until your update address shows the new version. If it stops after packing, run it again with the `.aar` file it made. It needs the [GitHub CLI](https://cli.github.com) with your login, an authorization that is still valid, and a profile from `xcrun notarytool store-credentials`.

### Use it with an AI coding agent

Verqod is a Swift library, not an MCP server. Claude Code, Codex, Cursor and similar agents can work with it from a local checkout: give them the [ready-made integration prompt](docs/AI-INTEGRATION.md). [llms.txt](llms.txt) is a short index of the documentation for AI tools.

## How it works

1. **Check.** The app downloads two small signed files over HTTPS: the root authorization and the release manifest. It verifies both against the root public key compiled into the app.
2. **Ask.** The user decides whether to install. Nothing is installed silently.
3. **Download and verify.** The archive must match the exact size and SHA-256 in the manifest.
4. **Drain.** The app stops accepting new sensitive work and finishes what is running.
5. **Hand over.** A one-shot, separately signed helper and the app authenticate each other. The helper verifies the new app's signature, entitlements, notarization and nested helper before the old app exits.
6. **Swap and restart.** The helper exchanges the two apps atomically and launches the new one.
7. **Confirm or restore.** The new version proves it is healthy and the update is committed. If it reports a failed start, the previous version is restored.

## Verqod or Sparkle?

[Sparkle](https://sparkle-project.org/) is the established update framework for macOS, and it is the right choice for most apps today: it is mature, widely used and ready for production. Verqod is a young project with a narrower goal.

| | Verqod | Sparkle |
|---|---|---|
| Maturity | New: stable API, in one public app since 30 December 2026 | Production, widely used |
| Language and scope | Swift package for one constrained update path | Full framework with UI, for Cocoa, SwiftUI, Qt and others |
| Update interface | Optional ready-made window in English and Turkish | Included, customizable |
| Apps that need administrator rights | Not supported by design; manual download instead | See the Sparkle documentation |

Consider Verqod if you want a small, rootless updater that you can read in full, and you are ready to test it with your app. Choose Sparkle if you want an updater that many apps already rely on. Verqod makes no claim to be more secure than Sparkle.

## What has been tested

| Area | Result |
|---|---|
| Unit and protocol tests | Run on every pull request, without secrets |
| Signed and notarized test apps | On 29 December 2026, a failed update restored the previous version and a good update was committed, on one Apple silicon Mac |
| Keynod integration | On 29 December 2026, an isolated, signed and notarized test build of Keynod updated itself and kept its synthetic vault entry unchanged |
| Real HTTPS update feed | On 29 December 2026, a signed and notarized Keynod test build found, downloaded and installed an update from GitHub Releases, with its metadata on a separate HTTPS host |
| Sample app, made with the `verqod` tool | On 29 December 2026, the signed and notarized sample app updated itself from GitHub Releases with the ready-made helper and `VerqodUpdater`, and kept its data. After a simulated unfinished update it opened in recovery. First-time setup on a new Mac was not part of this test |
| Universal sample app with a framework and a second program | On 29 December 2026, the signed and notarized sample app with the ready-made window installed two updates in a row from GitHub Releases. The second one was started by a copy running under Rosetta. Its data was kept, and each installed app was identical to the signed build |
| The code of 1.0 | On 30 December 2026, the signed and notarized universal sample app installed updates from GitHub Releases on Apple silicon. Each installed app was identical to the signed build, and its data was kept |
| Interrupted update | On 30 December 2026, the helper was stopped right after the new version was in place, once in the sample app and once in Keynod. At the next launch the app finished the update by itself, and later deleted the old copy. A real power cut has not been tried |
| A new version that crashes at once, or reports that it does not work | On 30 December 2026, the previous version was back within 10 seconds of the replacement and opened by itself, in both cases. The first tries failed and led to two fixes in 1.0; versions before 1.0 can keep the broken app |
| Keynod with the code of 1.0 | On 30 December 2026, a signed and notarized test build of Keynod went through all of these with a synthetic vault: a normal update, both kinds of broken version and an interruption. The vault file was unchanged after each |
| First-time setup | On 30 December 2026, the same Keynod test build, after this Mac's protection record had been removed, asked for the one-time setup, ran it after Touch ID and then installed the update. A missed approval changed nothing |
| Real Intel Macs, automatic installation | **Not tested yet.** The unit tests run on Intel for every pull request |
| Production app | [Keynod](https://github.com/OnurrUgur/keynod) 0.6.0, published on 30 December 2026, is the first. It reads its feed; its first real update comes with the next Keynod version |

The signed tests ran by hand on one Apple silicon Mac. Those of 29 December used versions before 1.0. Those of 30 December used the code of 1.0, except that the last fixes came after the sample app's tests; the Keynod tests ran after them. The tests do not prove that Verqod has no vulnerabilities, and no independent company has audited it.

## Known limitations

- Automatic installation works for apps the current user can write to.
- The feed does not say which processors a release is built for. If you drop Intel from a universal app, copies on Intel Macs download the update and then refuse it. Keep releases universal, or start a new feed for the new app.
- Apps signed with rights that weaken code signing, such as JIT compilation or disabled library validation, are refused. Most Electron apps need these rights.
- Copies of real 340 MB apps, one of them universal and both with frameworks, were packed, unpacked and verified on an Apple silicon Mac. No signed app like that has updated itself with Verqod yet.
- A release manifest is valid for at most 30 days and a root authorization for at most 90 days, so a real feed must be renewed regularly. `verqod status` can warn you in time.
- Archives can hold up to 20,000 entries and 2 GiB. They are not compressed, so users download the full size of the app. An update needs free space for about four copies of the app while it runs. Symbolic links are accepted only inside a framework, such as `Versions/Current`, and only to something in the folder that holds the link or below it. `Contents/MacOS` may hold more programs, signed by the same team, but no scripts.
- Each update keeps the previous app in a hidden folder next to the new one. `VerqodUpdater` deletes it the second time the new version starts normally.
- Update protection has to be set up again on a new Mac. After Migration Assistant, the setup refuses a feed older than the one the old Mac had seen, as long as the copied files are intact.
- After an interrupted update, for example by a power cut, the app checks at the next launch what was left behind and usually clears it up without asking. If a new version stops before it could prove that it works, the user has to decide. This has unit tests; it has not been tried with a real power cut.
- The helper's provisioning profile is checked against the current date at run time, so an expired profile or signing certificate blocks updates until the user installs a new version manually.
- Hosting the feed and keeping the keys safe are your job.

More detail is in the [security policy](SECURITY.md) and the [integration guide](docs/INTEGRATION.md).

## Frequently asked questions

### How do I add auto-update to a macOS app outside the Mac App Store?

You need signed release metadata, a verified download, and a safe way to replace the running app. Sparkle provides this for production today. Verqod provides the verification and replacement engine as a Swift package and is much younger.

### Does Verqod need an administrator password or a background daemon?

No. The helper runs once per update as the current user and then exits. If the app is in a location the user cannot write to, Verqod reports that and points to your manual download.

### Does Verqod work with SwiftUI and AppKit?

Yes. The optional `VerqodUI` library has a ready-made window that you open from either one. You can also draw your own on top of `VerqodUpdater`.

### Can I host updates on GitHub Releases?

You can host the app archive there. The two small signed metadata files need a stable HTTPS address that does not redirect, on a separate host.

### Does Verqod support Mac App Store, iOS, Windows or Linux apps?

No. The App Store updates its own apps, and Verqod relies on macOS code signing, notarization and Keychain features.

### Does it collect any data?

No. Verqod contacts only the update addresses you compile into your app and contains no analytics. macOS itself may ask Apple about a notarization while Verqod checks a new version.

### Is Verqod ready for production?

The API is stable and signed test apps update themselves with it. Keynod ships with it since 0.6.0, but no update has reached its users yet, and there has been no independent audit. If you need something proven today, choose Sparkle. If you choose Verqod, test it with your own signed app, keep offering a manual download, and [report what goes wrong](#report-a-problem).

## Report a problem

- **An update failed, or your app does not fit:** [open a bug report](https://github.com/OnurrUgur/verqod/issues/new?template=bug_report.md). It asks for the few facts that help most. Reports from Intel Macs are especially welcome, also when everything worked.
- **A security problem:** please [report it privately](https://github.com/OnurrUgur/verqod/security/advisories/new), not in an issue.

## Documentation

- [Integration guide](docs/INTEGRATION.md): host, helper, signing, feed and recovery
- [Working with AI coding agents](docs/AI-INTEGRATION.md)
- [Security policy and threat model](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md) and [how to move to a new version](docs/UPGRADING.md)

## Package listing

- [Swift Package Index](https://swiftpackageindex.com/OnurrUgur/verqod) — package catalog entry.

## Contributing

Issues and pull requests are welcome. Fork the repository, make your change on a branch and open a pull request; `main` accepts changes only through pull requests that pass CI. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

Please report vulnerabilities privately through [GitHub Security Advisories](https://github.com/OnurrUgur/verqod/security/advisories/new), not in a public issue.

## License

[MIT](LICENSE)
