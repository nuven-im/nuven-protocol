// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NuvenProtocol",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "NuvenProtocol", targets: ["NuvenProtocol"])],
    targets: [
        .target(name: "NuvenProtocol"),
        .testTarget(name: "NuvenProtocolTests", dependencies: ["NuvenProtocol"]),
    ]
)
