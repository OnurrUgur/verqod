// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SampleApp",
    platforms: [.macOS(.v14)],
    dependencies: [.package(path: "../..")],
    targets: [.executableTarget(name: "SampleApp", dependencies: [.product(name: "Verqod", package: "verqod"), .product(name: "VerqodUI", package: "verqod")])]
)
