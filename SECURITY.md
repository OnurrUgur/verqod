# Security policy

Verqod 1.0 is new. It has had no independent audit, and the first app in public use, Keynod 0.6.0, has shipped with it only since 30 December 2026. Test it with your own app and keep offering a manual download.

## Report a vulnerability

Use [private vulnerability reporting](https://github.com/OnurrUgur/verqod/security/advisories/new) on GitHub. Please do not open a public issue. Include the version, the macOS version and a minimal reproduction with synthetic data. Never send live credentials or private signing keys.

Fixes are made on the latest release only.

## Threat model

Verqod treats release authorization, download integrity, Apple platform signing and the identity of the installed app as separate checks. All of them must pass.

It is designed to refuse:

- tampered, expired, replayed or older release metadata
- downloads whose size or SHA-256 does not match the signed manifest
- an app with a different Team ID, bundle identifier or entitlement set, or without a valid signature and notarization
- a new release that lowers the security floors (epoch, sequence, oldest launchable build) declared by the installed one; a release may keep or raise them
- local processes that pretend to be the app or its helper
- unsafe staging, and replacement without a verified handoff

When Verqod cannot establish identity, permissions, recovery state or that the app has stopped, it refuses to replace the app automatically.

It does not protect against:

- a compromised macOS, or an attacker with administrator rights
- theft of your offline root key, or of your Developer ID together with your release key
- a new version that you signed yourself and that contains a vulnerability

## Metadata lifetime

A release manifest is valid for at most 30 days and a root authorization for at most 90 days. Serve the metadata from an explicit, stable HTTPS origin without redirects, separate from the release archives. Set `metadataOrigin` so that Verqod enforces this. To extend a release, sign new metadata with a higher sequence; never replace the archive of an existing version and never reset a checkpoint. A new root authorization needs a higher epoch and a sequence range above the previous one. Missing, expired, mismatched or replayed metadata is refused.

Before raising the epoch or sequence floor in a new release, publish an authorization that already satisfies it. Verqod refuses the update otherwise.

## Known limitations

- An update interrupted after the app begins its handoff leaves a marker and a journal, which are ordinary files of the user. At the next launch the app verifies its own signature and uses them only to decide how it starts: as usual, after proving that it works, or in recovery. They never authorize an update, and clearing them does not change the protected checkpoint. When the running app or its own journal can't be verified, it opens in recovery. When only the record of who started the update is missing, the app must prove once that it works. Journals of other apps and folders without an entry are ignored.
- The helper's provisioning profile and the certificate that signed it are checked against the current date at run time. Once either expires, automatic updates and recovery stop until a new version is installed manually.
- The protected checkpoint belongs to one Mac and does not move to a new one. When the app's Verqod folder arrives without its Keychain item, the user can set up protection again. The helper then asks for the user's approval and refuses a feed older than the signed evidence in that folder. Someone who can delete the folder can get an ordinary first setup instead, so this protects against mistakes and old feeds, not against a process running as the same user.
- After an update, the previous app stays next to the new one in a hidden folder, renamed so that it does not open as an app. `VerqodUpdater` deletes it at a later normal launch, and only a private folder that belongs to the same app.
- A process running as the same user could modify an app bundle between the last check and the swap. Verqod checks both apps again after the swap. It goes back to the previous app by itself only when both are still exactly what it checked before. Otherwise it starts nothing, leaves both in place and the user needs a manual download.
- The signed end-to-end tests were run by hand on one Apple silicon Mac with test apps, some of them with a real HTTPS feed and one under Rosetta. No update has been installed on a real Intel Mac or in an app in public use. There has been no independent audit.
