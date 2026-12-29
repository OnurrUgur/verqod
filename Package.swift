// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Verqod",
    platforms: [.macOS(.v14)],
    products: [.library(name: "Verqod", targets: ["Verqod"])],
    dependencies: [],
    targets: [
        .target(name: "Verqod", linkerSettings: [.linkedLibrary("bsm", .when(platforms: [.macOS]))]),
        .testTarget(name: "VerqodTests", dependencies: ["Verqod"])
    ]
)
