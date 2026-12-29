// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name:"VerifierDemo",
    platforms:[.macOS(.v14)],
    dependencies:[.package(path:"../..")],
    targets:[.executableTarget(name:"VerifierDemo",dependencies:[.product(name:"Verqod",package:"Verqod")])]
)
