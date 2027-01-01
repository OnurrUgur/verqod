# Changelog

This project uses [Semantic Versioning](https://semver.org/). From 1.0 on, only a new first number may break your code.

## [Unreleased]

- New command `verqod setup`: makes the keys, `verqod.json`, a GitHub Pages repository for the feed and the first authorization, checks Apple's profile, and remembers the files so that `verqod release` needs only the app.
- New command `verqod release`: seals, notarizes and packs a built app, uploads a draft GitHub release, asks once, then publishes it and pushes the signed feed. A release that stopped can be continued with its archive.
- The README makes the keys before `init` needs one, and its commands can be copied.

## [1.0.0] - 2026-12-30

The API is stable from here on. Not tried yet: an automatic installation on a real Intel Mac, and an app in public use. See [what has been tested](README.md#what-has-been-tested).

- Universal apps (Apple silicon and Intel in one app) can be sealed, packed and installed. The helper must be built for the same processors as the app, and both halves of each must pass every check.
- `Contents/MacOS` may hold more than one program, when each is signed by the same team with the hardened runtime.
- Apps may contain frameworks in the standard layout. A symbolic link must stay inside its framework, lead to a file or folder of the same archive and never point upwards.
- Apps may be as large as 2 GiB with 20,000 items, up from 64 MiB and 1,024. The download, the helper and the tools read archives from disk in pieces instead of keeping them in memory.
- `VerqodHostClient.prepare` can report download progress.
- File names may use other languages and characters such as `@`, `+` and brackets. Refused are `/ : \ %`, invisible characters, and two names that a Mac disk treats as the same.
- `VerqodUpdater` clears up an interrupted update at the next launch. The user is asked only when a new version could not prove that it works, or when something can't be verified. `repair` says what happened.
- `VerqodUpdater` deletes the previous app and other leftovers of finished updates.
- Update protection can be set up again on a new Mac after Migration Assistant. While the copied files are intact, it refuses a feed older than the one the old Mac had seen.
- `verqod renew` signs the newest release again without its archive, and `verqod status` warns before the feed ends. `Examples/feed-watch.yml` runs that check every day on GitHub.
- New library `VerqodUI` with `VerqodUpdateWindow`: a finished window for searching, first-time setup, progress, cancelling, problems and recovery, in English and Turkish. An optional daily check opens it only for a new version.
- `VerqodUpdater.downloadProgress` reports the finished part of a download.
- When a new version crashes at its first start, macOS refuses to start it, or it reports that it does not work, the helper notices at once and brings the previous version back.
- `VerqodHostClient.start` is `async` and has no default transaction, and `VerqodPreparedUpdate.discard()` deletes a download that is not used. `UpdateAdmissionGate.drain` waits 30 seconds when asked for more, and `UpdatePolicy` expects `aar` archives by default.
- Installed apps with Verqod 0.2 or older refuse universal apps, frameworks, more programs, larger apps and the new file names. See the [upgrade guide](docs/UPGRADING.md).

## [0.2.0] - 2026-12-29

- New command line tool, `verqod doctor <App.app>`: explains offline what is missing before Verqod can update an app. It changes nothing and needs no keys.
- `verqod pack <App.app> --output <folder>` writes the update archive, reads it back with the engine's reader and runs doctor on the unpacked copy. It never overwrites a file and signs nothing.
- `verqod keygen`, `verqod authorize` and `verqod sign` make the keys and the signed feed, keep every signed file in `history/`, and check each result with the verifier the app uses.
- `VerqodStockHelper` is a ready-made helper program, `VerqodConfiguration.sealedInRunningCode()` loads the sealed configuration, and `VerqodUpdateMarker` keeps an app and its helper from working against each other. The new sealed key `ManualDownloadURL` is required to use them.
- `VerqodUpdater` runs the app's side of an update: launch checks, setup, installation, cancelling and recovery. It has no window yet; an app binds its own view to it.
- `verqod init` and `verqod seal` add the helper and the sealed configuration to a built app and sign both. `Examples/SampleApp` is a complete small app that updates itself.
- `verqod sign` refuses a release that changes values installed apps compare, such as the addresses or the entitlements.
- New guide: [how to move to a new version](docs/UPGRADING.md). Every release now says what to change.
- The signed sample app and an isolated Keynod test build updated themselves over the internet, with the archive on GitHub Releases and the signed metadata on a separate HTTPS host.

## [0.1.2] - 2026-12-29

- An update is refused when the new version has no sealed configuration, or raises its epoch or sequence floor above what the authorization installing it allows.
- The integration guide documents the sealed configuration keys and what each security floor does.
- The README and security policy list more limitations: archive contents, retained copies and moving to a new Mac.

## [0.1.1] - 2026-12-29

Published by mistake with the same code as 0.1.0. Use 0.1.2.

## [0.1.0] - 2026-12-29

First public developer preview. Not for production updates.

- Signed release manifests, offline root authorization and scoped release keys.
- Protected checkpoint against rollback and replay, with explicit setup, repair and recovery operations.
- Bounded HTTPS downloads and archive verification.
- Code signature, entitlement and notarization checks for the app and its nested helper.
- Rootless atomic replacement, restart, health confirmation and restore of the previous version.
- Host admission gate that drains running work before an update.
- A new release may raise its security floors (epoch, sequence, launchable build) but never lower them.
- Offline verifier example.

[Unreleased]: https://github.com/OnurrUgur/verqod/compare/1.0.0...HEAD
[1.0.0]: https://github.com/OnurrUgur/verqod/compare/0.2.0...1.0.0
[0.2.0]: https://github.com/OnurrUgur/verqod/compare/0.1.2...0.2.0
[0.1.2]: https://github.com/OnurrUgur/verqod/compare/0.1.1...0.1.2
[0.1.1]: https://github.com/OnurrUgur/verqod/releases/tag/0.1.1
[0.1.0]: https://github.com/OnurrUgur/verqod/releases/tag/0.1.0
