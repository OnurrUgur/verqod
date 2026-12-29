import Foundation
import Verqod

let usage = """
verqod: tools for apps that update with Verqod

  verqod doctor <App.app> [--json]
  verqod pack <App.app> --output <folder> [--json]

doctor explains what is missing before Verqod can update the app. It works
offline, changes nothing and needs no keys. It does not prove that an app is
ready to ship: checks it could not make are listed as "not checked".

pack writes the update archive of a signed app. It unpacks the result to a
temporary folder and runs doctor on that copy first, and never overwrites a
file. It signs nothing. Notarize and staple the app before you pack it.

Exit codes: 0 no problem found, 1 at least one problem, 2 wrong usage.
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

switch command {
case "doctor":
    guard arguments.count == 1, !arguments[0].hasPrefix("-") else { stop(usage) }
    let report = IntegrationDiagnostics.inspect(app: URL(fileURLWithPath: arguments[0]))
    show(report)
    exit(report.hasFailure ? 1 : 0)
case "pack":
    guard arguments.count == 3, let flag = arguments.firstIndex(of: "--output"), flag < 2 else { stop(usage) }
    let output = arguments[flag + 1]
    arguments.removeSubrange(flag...(flag + 1))
    guard !arguments[0].hasPrefix("-"), !output.hasPrefix("-") else { stop(usage) }
    do {
        let update = try UpdatePackager.pack(app: URL(fileURLWithPath: arguments[0]), into: URL(fileURLWithPath: output, isDirectory: true))
        if json { printJSON(update) } else {
            print("""
            Wrote \(update.file) for version \(update.version) (build \(update.build)).

              size     \(update.size)
              sha256   \(update.sha256)
              publish  \(update.url)
            """)
        }
    } catch {
        if case PackagingError.doctorFoundProblems(let report) = error { show(report) }
        FileHandle.standardError.write(Data("\(error)\n".utf8))
        exit(1)
    }
default: stop(usage)
}
