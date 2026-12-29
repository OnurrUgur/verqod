# Changelog

This project uses [Semantic Versioning](https://semver.org/). Before 1.0, minor versions may break the API.

## [Unreleased]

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

[Unreleased]: https://github.com/OnurrUgur/verqod/compare/0.1.0...HEAD
[0.1.0]: https://github.com/OnurrUgur/verqod/releases/tag/0.1.0
