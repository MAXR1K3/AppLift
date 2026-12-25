// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "AppLift", platforms: [.macOS(.v14)], products: [.executable(name: "AppLift", targets: ["AppLift"])], targets: [.target(name: "AppLiftCore"), .executableTarget(name: "AppLift", dependencies: ["AppLiftCore"]), .testTarget(name: "AppLiftCoreTests", dependencies: ["AppLiftCore"]), .testTarget(name: "AppLiftUITests", dependencies: ["AppLift"])])
