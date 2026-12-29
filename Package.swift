// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Verqod",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "Verqod", targets: ["Verqod"]),
        .library(name: "VerqodUI", targets: ["VerqodUI"]),
        .executable(name: "verqod", targets: ["VerqodCLI"]),
        .executable(name: "VerqodHelper", targets: ["VerqodHelper"])
    ],
    dependencies: [],
    targets: [
        .target(name: "Verqod", linkerSettings: [.linkedLibrary("bsm", .when(platforms: [.macOS]))]),
        .target(name: "VerqodUI", dependencies: ["Verqod"]),
        .executableTarget(name: "VerqodCLI", dependencies: ["Verqod"]),
        .executableTarget(name: "VerqodHelper", dependencies: ["Verqod"]),
        .testTarget(name: "VerqodTests", dependencies: ["Verqod"]),
        .testTarget(name: "VerqodUITests", dependencies: ["VerqodUI", "Verqod"])
    ]
)
