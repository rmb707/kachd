// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "KachdCore",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "KachdCore", targets: ["KachdCoreFFI"])],
    targets: [.binaryTarget(name: "KachdCoreFFI", path: "Frameworks/KachdCore.xcframework")]
)
