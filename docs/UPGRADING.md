# Move to a new Verqod version

Verqod is compiled into your app, so it does not update itself. You choose a version, build your app with it and publish that build as a normal app release.

## Hear about new versions

- On GitHub, choose **Watch → Custom → Releases** in the [repository](https://github.com/OnurrUgur/verqod).
- Let [Dependabot](https://docs.github.com/en/code-security/dependabot) open a pull request for you. Add this to `.github/dependabot.yml` in your app's repository:

  ```yaml
  version: 2
  updates:
    - package-ecosystem: swift
      directory: /
      schedule:
        interval: weekly
  ```
- Security fixes are also published as [security advisories](https://github.com/OnurrUgur/verqod/security/advisories).

## What the numbers mean

- `0.x`: a new middle number may change the API. A new last number does not.
- From 1.0 on, only a new first number may break your code. One exception: an enum such as `VerqodUpdater.Problem` can get a new case with a new middle number. If your `switch` names every case, the compiler then tells you what to add.
- A published version never changes. A bad one is marked in the changelog and replaced by a new number.

## Steps for every upgrade

1. Read the section for your version below and the [changelog](../CHANGELOG.md).
2. Change `exact:` in `Package.swift`, or the version in Xcode, and build.
3. Build the `verqod` tool and the helper from the same version, then run `verqod seal` and `verqod doctor`.
4. Install the previous release of your app on a test Mac and let it update to the new build. The version that is already installed does the updating, so test from each version your users still have.
5. Publish.

Never lower a security floor, and keep the values listed under [Raise security floors safely](INTEGRATION.md#raise-security-floors-safely) as they are: root key, addresses, asset prefix, helper identifier, team, program name and entitlements. Installed apps refuse a release that changes them, without telling the user. `verqod sign` stops you if it knows the previous release. If you must change one, offer that release as a manual download.

## Versions

### 1.0.0

From 0.2.0: an app built for one kind of processor changes nothing. To use what is new, publish **two releases in this order**:

1. Your app in its present shape, built with the new Verqod version.
2. The universal app, or the app with frameworks, more programs, more than 64 MiB or the new file names.

If you call `VerqodHostClient.start` yourself, it is now `async` and needs the `transaction` that you gave to the marker. `VerqodUpdater` already does this. A verifier of your own that relied on the `dmg` default of `UpdatePolicy` must now say `assetExtension: "dmg"`.

The installed version does the updating, and one built with 0.2.0 or older refuses the second kind of release without telling the user. People who skipped the first release need a manual download, so keep offering one.

### 0.2.0

From 0.1.2: no public API was removed. If you keep your own helper and update flow, change nothing. To switch to the ready-made parts:

- Add `ManualDownloadURL` to the sealed configuration, or let `verqod init` and `verqod seal` write all of it.
- Replace your helper's program with `VerqodStockHelper.main()`, keep its bundle identifier, and name it `VerqodHelper.app`. An installed app looks for the helper name it was built with, so a helper with another name can't be switched by an automatic update. Publish that one release as a manual download.
- Replace your own update marker with `VerqodUpdateMarker.standard(product:)`, in the app and the helper in the same release.
