# Contributing to Verqod

Thanks for helping. Verqod replaces running apps, so changes are reviewed with care and small pull requests land fastest.

## Build and test

You need macOS 14 or later and Swift 5.9 or later. No Apple Developer account is needed.

```sh
swift test
swift build -c release
swift run --package-path Examples/VerifierDemo
```

Tests that need signed and notarized fixtures are skipped unless they are enabled with environment variables. You do not need them to contribute; say in the pull request if your change affects code they cover.

## Pull requests

1. Fork the repository and create a branch in your fork.
2. Keep to one change, with a short description of what and why.
3. Add or update tests for behaviour you change. A bug fix needs a test that fails without it.
4. Open a pull request against `main`. Nobody pushes to `main` directly; CI must pass and a maintainer merges.

If users would notice the change, add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).

## Rules

- No third-party package dependencies. CI rejects them.
- No telemetry, and no network access beyond the update addresses the host app configures.
- Do not weaken signature, entitlement, notarization, manifest, checkpoint or peer checks to make a test pass.
- Anything unclear must fail closed. Do not turn an unknown outcome into success or an automatic retry.
- Say how your change affects the threat model in [SECURITY.md](SECURITY.md) when it touches verification, the helper, the checkpoint, the socket or replacement.
- Never commit real keys, certificates, provisioning profiles or personal data. Tests create temporary keys.

## Security issues

Do not open a public issue. Use [private vulnerability reporting](https://github.com/OnurrUgur/verqod/security/advisories/new).

## License

By contributing you agree that your contribution is licensed under the project's MIT license.

## Releases (maintainers)

Published releases can't be changed or withdrawn. Merge the pull request that adds the version to `CHANGELOG.md`, `docs/UPGRADING.md`, `README.md` and `docs/INTEGRATION.md`, wait for CI on `main`, then run:

```sh
python3 scripts/release.py 1.2.3            # checks only
python3 scripts/release.py 1.2.3 --publish
```

It refuses code that was already released, a commit without passing checks, and a version without release notes. GitHub also rejects a tag on a commit whose checks have not passed.
