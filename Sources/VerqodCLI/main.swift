import Foundation
import Verqod

let usage = """
verqod: tools for apps that update with Verqod

  verqod init --team <team id> --app-id <bundle id> --root-public-key <base64>
              --metadata <https folder> --releases <https folder>
              --download-page <https page> [--output verqod.json]
  verqod seal <App.app> --plan verqod.json --identity <certificate name>
              --helper-profile <file> --output <folder>
              [--entitlements <file>] [--keychain <file>] [--helper <program>]
  verqod doctor <App.app> [--own-loader]
  verqod pack <App.app> --output <folder> [--own-loader]
  verqod keygen --output <file>
  verqod authorize --product <bundle id> --root-key <file>
                   --release-public-key <base64> --feed <folder> [--days 90]
  verqod sign <archive.aar> --release-key <file> --feed <folder> [--days 30]
  verqod renew --release-key <file> --feed <folder> [--days 30]
  verqod status --feed <folder> --root-public-key <base64> [--warn 10]
  verqod status --plan verqod.json [--warn 10]

Nothing is uploaded. Every command accepts --json. Two commands use the network:
seal, when codesign asks Apple for a timestamp, and status --plan, which
downloads the two public feed files.

init       writes verqod.json, the choices you make once. It holds no secret.
seal       puts the ready-made helper and the configuration into a copy of
           your built app, signs both with your Developer ID certificate and
           runs doctor. Notarize and staple the result.
doctor     says what is missing before Verqod can update the app. It changes
           nothing. Checks it could not make are listed as "not checked".
           --own-loader is for apps with their own helper program.
pack       writes the update archive of a signed app, after unpacking it to a
           temporary folder and running doctor on that copy. Notarize and
           staple the app before you pack it.
keygen     makes a private key file and prints its public half. Make two: a
           root key that you keep offline, and a release key.
authorize  lets the release key sign releases, for at most 90 days. This is
           the only command that needs the root key.
sign       signs the manifest of an archive, for at most 30 days.
renew      signs the newest manifest again with a later end. It does not need
           the archive.
status     says how long the feed is still valid. It ends with exit code 1 when
           something ends within --warn days, so a daily job can warn you.
           --plan checks the published feed, --feed a folder.

A key file is not encrypted. Keep it in a password manager, on a removable disk
or in your CI's secret store. pack, keygen and the feed's history never
overwrite a file.

Exit codes: 0 done, 1 a problem was found, 2 wrong usage.
"""

func stop(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(2)
}

var arguments = Array(CommandLine.arguments.dropFirst())
if arguments.isEmpty || ["help", "--help", "-h"].contains(arguments[0]) {
    print(usage)
    exit(arguments.isEmpty ? 2 : 0)
}
let command = arguments.removeFirst()
let json = arguments.contains("--json")
arguments.removeAll { $0 == "--json" }
let ownLoader = ["doctor", "pack"].contains(command) && arguments.contains("--own-loader")
if ownLoader { arguments.removeAll { $0 == "--own-loader" } }


/// Takes `--name value` out of the arguments. Unknown options are an error later.
func option(_ name: String) -> String? {
    guard let index = arguments.firstIndex(of: name) else { return nil }
    guard index + 1 < arguments.count, !arguments[index + 1].hasPrefix("--") else { stop("\(name) needs a value.\n\n\(usage)") }
    let value = arguments[index + 1]
    arguments.removeSubrange(index...(index + 1))
    return value
}
func required(_ name: String) -> String { option(name) ?? { stop("\(command) needs \(name).\n\n\(usage)") }() }
func days(_ fallback: Int) -> Int {
    guard let text = option("--days") else { return fallback }
    guard let number = Int(text) else { stop("--days needs a whole number.") }
    return number
}
func onlyArgument() -> URL {
    guard arguments.count == 1, !arguments[0].hasPrefix("-") else { stop(usage) }
    return URL(fileURLWithPath: arguments[0])
}
func file(_ path: String) -> URL { URL(fileURLWithPath: path) }

func printJSON(_ value: some Encodable) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    guard let data = try? encoder.encode(value) else { stop("The result could not be written as JSON.") }
    print(String(decoding: data, as: UTF8.self))
}

func show(_ report: DiagnosticReport) {
    if json { return printJSON(report) }
    let labels: [DiagnosticFinding.Status: String] = [.pass: "ok         ", .fail: "PROBLEM    ", .warning: "warning    ", .notChecked: "not checked"]
    print("Checking \(report.app)\n")
    for finding in report.findings {
        print("\(labels[finding.status]!)  \(finding.message)")
        if let fix = finding.fix { print("             → \(fix)") }
    }
    let problems = report.findings.filter { $0.status == .fail }.count
    print(problems == 0 ? "\nNo problem found in the checks that ran." : "\n\(problems) problem\(problems == 1 ? "" : "s") found.")
}

do {
    switch command {
    case "doctor":
        let report = IntegrationDiagnostics.inspect(app: onlyArgument(), ownLoader: ownLoader)
        show(report)
        exit(report.hasFailure ? 1 : 0)
    case "init":
        let appID = required("--app-id"), output = option("--output") ?? "verqod.json"
        let plan = SealingPlan(teamID: required("--team"), bundleID: appID, rootPublicKey: required("--root-public-key"),
                               metadataBase: required("--metadata"), releaseBase: required("--releases"),
                               assetPrefix: (appID.split(separator: ".").last.map(String.init) ?? "App") + "-", manualDownloadURL: required("--download-page"))
        guard arguments.isEmpty else { stop(usage) }
        try plan.write(to: file(output))
        if json { printJSON(plan) } else {
            print("""
            Wrote \(output).

            In your Apple developer account, register the identifier \(plan.helperIdentifier) and create a
            Developer ID provisioning profile for it. verqod seal needs that file.
            """)
        }
    case "seal":
        let plan = try SealingPlan.read(file(required("--plan"))), output = file(required("--output"))
        let signing = AppSealer.Signing(identity: required("--identity"), keychain: option("--keychain"),
                                        helperProfile: file(required("--helper-profile")), entitlements: option("--entitlements").map(file))
        let ownFolder = (Bundle.main.executableURL ?? file(CommandLine.arguments[0])).resolvingSymlinksInPath().deletingLastPathComponent()
        let helper = option("--helper").map(file) ?? ownFolder.appendingPathComponent("VerqodHelper")
        let app = onlyArgument()
        show(try AppSealer.seal(app: app, plan: plan, helper: helper, signing: signing, output: output.appendingPathComponent(app.lastPathComponent)))
    case "pack":
        let output = required("--output")
        let update = try UpdatePackager.pack(app: onlyArgument(), into: file(output), ownLoader: ownLoader)
        if json { printJSON(update) } else {
            print("""
            Wrote \(update.file) for version \(update.version) (build \(update.build)).

              size     \(update.size)
              sha256   \(update.sha256)
              publish  \(update.url)
            """)
        }
    case "keygen":
        let output = required("--output")
        guard arguments.isEmpty else { stop(usage) }
        let publicKey = try SigningKeyFile.create(at: file(output))
        if json { printJSON(["publicKey": publicKey]) } else {
            print("Wrote a private key. Anyone who has this file can sign as you.\n\n  public key  \(publicKey)")
        }
    case "status":
        guard let warn = Int(option("--warn") ?? "10"), (0...90).contains(warn) else { stop("--warn needs a number of days from 0 to 90.") }
        let status: FeedStatus
        if let plan = option("--plan") {
            guard arguments.isEmpty else { stop(usage) }
            status = try await FeedStatus.published(SealingPlan.read(file(plan)), warnDays: warn)
        } else {
            let folder = file(required("--feed")), key = required("--root-public-key")
            guard arguments.isEmpty else { stop(usage) }
            status = try FeedStatus.folder(folder, rootPublicKey: key, warnDays: warn)
        }
        if json { printJSON(status) } else {
            print("Version \(status.version) (build \(status.build))\n\n  manifest       valid until \(status.manifestExpires)\n  authorization  valid until \(status.authorizationExpires), \(status.manifestsLeft) more manifests")
            for problem in status.problems { print("\n\(problem)") }
        }
        exit(status.problems.isEmpty ? 0 : 1)
    case "authorize", "sign", "renew":
        let feed = file(required("--feed")), signed: FeedSigner.Signed
        if command == "authorize" {
            let product = required("--product"), root = required("--root-key"), release = required("--release-public-key"), length = days(90)
            guard arguments.isEmpty else { stop(usage) }
            signed = try FeedSigner.authorize(product: product, rootKey: file(root), releasePublicKey: release, days: length, feed: feed)
        } else if command == "renew" {
            let key = required("--release-key"), length = days(30)
            guard arguments.isEmpty else { stop(usage) }
            signed = try FeedSigner.renew(releaseKey: file(key), days: length, feed: feed)
        } else {
            let key = required("--release-key"), length = days(30)
            signed = try FeedSigner.sign(archive: onlyArgument(), releaseKey: file(key), days: length, feed: feed)
        }
        if json { printJSON(signed) } else {
            print("Signed \(command == "authorize" ? "an authorization" : signed.file): epoch \(signed.epoch), sequence \(signed.sequence), valid until \(signed.expires).")
            if command == "authorize" { print("It takes effect with the next verqod sign, which writes both feed files. Run that now.") }
        }
    default: stop(usage)
    }
} catch {
    if case PackagingError.doctorFoundProblems(let report) = error { show(report) }
    if case SealingError.doctorFoundProblems(let report) = error { show(report) }
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
