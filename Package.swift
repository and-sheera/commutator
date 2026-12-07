// swift-tools-version: 6.0
import PackageDescription
import Foundation

let routingArchive = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("Build/RoutingCore/aarch64-apple-darwin/release/libcommutator_routing.a").path

let package = Package(
    name: "VPNRouter",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "VPNRouterCore", targets: ["VPNRouterCore"]),
        .executable(name: "VPNRouterApp", targets: ["VPNRouterApp"]),
        .executable(name: "VPNRouterDaemon", targets: ["VPNRouterDaemon"]),
    ],
    targets: [
        .target(name: "VPNRouterCore", dependencies: ["RoutingCoreABI"],
                linkerSettings: [.unsafeFlags(["-Xlinker", routingArchive])]),
        .systemLibrary(name: "RoutingCoreABI"),
        .systemLibrary(name: "SlintDesktopABI"),
        .executableTarget(name: "VPNRouterApp", dependencies: ["VPNRouterCore", "SlintDesktopABI"]),
        .executableTarget(name: "VPNRouterDaemon", dependencies: ["VPNRouterCore"]),
        .testTarget(name: "VPNRouterCoreTests", dependencies: ["VPNRouterCore", "VPNRouterDaemon"]),
    ]
)
