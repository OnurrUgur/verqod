import Foundation
import Verqod

let usage = """
verqod: tools for apps that update with Verqod

  verqod doctor <App.app> [--json]

doctor explains what is missing before Verqod can update the app. It works
offline, changes nothing and needs no keys. It does not prove that an app is
ready to ship: checks it could not make are listed as "not checked".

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
guard arguments.removeFirst() == "doctor" else { stop(usage) }
let json = arguments.contains("--json")
arguments.removeAll { $0 == "--json" }
guard arguments.count == 1, !arguments[0].hasPrefix("-") else { stop(usage) }

let report = IntegrationDiagnostics.inspect(app: URL(fileURLWithPath: arguments[0]))
if json {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    print(String(decoding: try encoder.encode(report), as: UTF8.self))
} else {
    let labels: [DiagnosticFinding.Status: String] = [.pass: "ok         ", .fail: "PROBLEM    ", .warning: "warning    ", .notChecked: "not checked"]
    print("Checking \(report.app)\n")
    for finding in report.findings {
        print("\(labels[finding.status]!)  \(finding.message)")
        if let fix = finding.fix { print("             → \(fix)") }
    }
    let problems = report.findings.filter { $0.status == .fail }.count
    print(problems == 0 ? "\nNo problem found in the checks that ran." : "\n\(problems) problem\(problems == 1 ? "" : "s") found.")
}
exit(report.hasFailure ? 1 : 0)
