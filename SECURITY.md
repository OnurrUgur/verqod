# Security policy

Verqod is a developer preview. Do not use it for production updates yet.

## Report a vulnerability

Use [private vulnerability reporting](https://github.com/OnurrUgur/verqod/security/advisories/new) on GitHub. Please do not open a public issue. Include the version, the macOS version and a minimal reproduction with synthetic data. Never send live credentials or private signing keys.

Fixes are made on the latest 0.x release only.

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

- An update interrupted after the app begins its handoff can end in an unknown state. Verqod reports this and keeps its evidence; it does not guess, retry or reset. Recovery needs the matching signed release and valid metadata, so the host app should plan for the case where neither is available, and should not lock users out of their own data meanwhile.
- The helper's provisioning profile and the certificate that signed it are checked against the current date at run time. Once either expires, automatic updates and recovery stop until a new version is installed manually.
- The protected checkpoint belongs to one Mac and does not move to a new one. If the app's Verqod folder arrives without its Keychain item, for example after a migration, automatic updates stay off and there is no built-in reset yet.
- After an update, the previous app stays next to the new one in a hidden folder, renamed so that it does not open as an app. Verqod does not delete it.
- A process running as the same user could modify an app bundle between the last check and the swap. Verqod checks again after the swap and restores the previous app when it can still verify it.
- The signed end-to-end tests were run by hand on one Mac with test apps. One of them used a real HTTPS feed. Intel Macs and a production app have not been tested. There has been no independent audit.
